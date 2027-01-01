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

struct ConflictDecisionCloudItem {
    conflict_pending_decision_route::ParsedCloudArtifact artifact{};
    fs::path fullArtifactPath;
    fs::path fullOriginalPath;
    std::wstring relArtifactPath;
    std::wstring resolvedOriginalRelPath;
    bool artifactExists = false;
    bool originalExists = false;
    std::uint64_t artifactSize = 0;
    std::uint64_t originalSize = 0;
};

struct WpsPendingSummaryItem {
    std::wstring kind;
    std::wstring id;
    std::wstring path;
    std::uint64_t size = 0;
    bool isUpdate = false;
};

bool conflictDecisionWpsPendingChecked = false;
bool conflictDecisionWpsPendingReadable = false;
bool conflictDecisionWpsPendingBusy = false;
bool conflictDecisionWpsPendingHasClearable = false;
bool conflictDecisionWpsPendingHasLocalReplace = false;
std::vector<WpsPendingSummaryItem> conflictDecisionWpsPendingItems;
std::wstring conflictDecisionWpsReviewDigest;
fs::path conflictDecisionWpsPendingRoot;
fs::path conflictDecisionWpsPendingState;

bool conflictDecisionBusy = false;
bool conflictDecisionUpdatingList = false;
wps_watch_ui::Attention conflictDecisionWpsAttention = wps_watch_ui::Attention::None;
bool conflictDecisionDirectS3Hold = false;
conflict_pending_decision_route::WpsInspectResult conflictDecisionLastInspect{};
conflict_pending_decision_route::WpsSettleResult conflictDecisionLastSettle{};
conflict_pending_decision_route::DecisionRoute conflictDecisionRoute{};
fs::path conflictDecisionInspectedRoot;
fs::path conflictDecisionInspectedState;
std::wstring conflictDecisionCopyableSummary;

// Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) local conflict/archive scan cache.
std::vector<ConflictDecisionCloudItem> conflictDecisionCloudItems;
int conflictDecisionSelectedCloudIndex = -1;
fs::path conflictDecisionLastCloudScanRoot;
int conflictDecisionLastCloudScanMode = -1;
int conflictDecisionLastCloudScanPanelState = -1;
ULONGLONG conflictDecisionLastCloudScanTick = 0;
bool conflictDecisionCloudScanTruncated = false;
bool conflictDecisionCloudArchiveReviewRequested = false;
std::uint64_t conflictDecisionCloudScanGen = 0;
bool conflictDecisionCloudScanInFlight = false;
bool conflictDecisionCloudScanRescanQueued = false;
fs::path conflictDecisionQueuedScanRoot;
int conflictDecisionQueuedScanMode = -1;
bool conflictDecisionQueuedAnnounceRecheck = false;
std::wstring conflictDecisionLastCloudActionNotice;
std::uint32_t conflictDecisionBatchCounter = 0;

// WinUI 3 controls owned by the on-demand decision card (all dedicated AutomationIds).
Border conflictDecisionCard{nullptr};
InfoBar conflictDecisionInfoBar{nullptr};
ProgressRing conflictDecisionProgress{nullptr};
TextBlock conflictDecisionStatusText{nullptr};
TextBlock conflictDecisionProviderNoteText{nullptr};
Button conflictDecisionOpenFolderBtn{nullptr};
Button conflictDecisionHistoryBtn{nullptr};
Button conflictDecisionRecheckBtn{nullptr};
Button conflictDecisionWpsInspectBtn{nullptr};
Button conflictDecisionWpsClearPendingBtn{nullptr};
Button conflictDecisionWpsSettleBtn{nullptr};
Button conflictDecisionDisconnectBtn{nullptr};
Button conflictDecisionActivityBtn{nullptr};
Button conflictDecisionSettingsBtn{nullptr};
Button conflictDecisionCopyResultBtn{nullptr};
Button conflictDecisionOpenOriginalBtn{nullptr};
Button conflictDecisionOpenConflictCopyBtn{nullptr};
Button conflictDecisionOpenWorkArchiveBtn{nullptr};
Button conflictDecisionKeepLocalBtn{nullptr};
Button conflictDecisionKeepCloudBtn{nullptr};
Button conflictDecisionCopyOutBtn{nullptr};
Button conflictDecisionOnlineRecycleBtn{nullptr};
Grid conflictDecisionPrimaryRow{nullptr};
Grid conflictDecisionInspectRow{nullptr};
Grid conflictDecisionSecondaryRow{nullptr};
ListView conflictDecisionResultList{nullptr};

std::wstring conflict_decision_tr(std::wstring_view en, std::wstring_view zh) const {
    return std::wstring(ui::chinese() ? zh : en);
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
    conflictDecisionWpsPendingChecked = false;
    conflictDecisionWpsPendingReadable = false;
    conflictDecisionWpsPendingHasClearable = false;
    conflictDecisionWpsPendingHasLocalReplace = false;
    conflictDecisionWpsPendingItems.clear();
    conflictDecisionWpsReviewDigest.clear();
    conflictDecisionWpsPendingRoot.clear();
    conflictDecisionWpsPendingState.clear();
}

// The settings page and Explorer must inspect and clear exactly the same
// batch. A missing review always selects inspection, never a clear.
static ConflictDecisionExecOutput conflict_decision_pending_command(
    fs::path const& root, fs::path const& state,
    std::optional<std::wstring> const& review = {}) noexcept {
    try {
        if (root.empty() || state.empty()) return {};
        auto paths = L" --root " + quote(root.wstring()) + L" --state " + quote(state.wstring());
        if (!review)
            return conflict_decision_invoke_isolated_cli(L"wps-pending-inspect" + paths + L" --json", 30000);
        if (review->size() != 64 || review->find_first_not_of(L"0123456789abcdef") != std::wstring::npos)
            return {};
        return conflict_decision_invoke_isolated_cli(
            L"wps-pending-clear" + paths + L" --kind all-unconfirmed --confirm-user-decision --review-digest " +
            *review, 30000);
    } catch (...) {
        return {};
    }
}

static bool conflict_decision_parse_wps_pending_json(
    std::string const& raw,
    std::vector<WpsPendingSummaryItem>& outItems,
    bool& hasClearable,
    bool& hasLocalReplace,
    std::wstring& reviewDigest) {
    reviewDigest.clear();
    outItems.clear();
    hasClearable = false;
    hasLocalReplace = false;
    try {
        auto obj = Windows::Data::Json::JsonObject::Parse(to_hstring(raw));
        auto arr = obj.GetNamedArray(L"items");
        if (obj.GetNamedString(L"status") != L"ok" || obj.GetNamedNumber(L"count") != arr.Size())
            return false;
        auto digest = std::wstring(obj.GetNamedString(L"review_digest", L""));
        if (digest.size() == 64 && digest.find_first_not_of(L"0123456789abcdef") == std::wstring::npos)
            reviewDigest = std::move(digest);
        hasClearable = !reviewDigest.empty() && obj.GetNamedBoolean(L"has_clearable", false);
        hasLocalReplace = obj.GetNamedBoolean(L"has_local_replace", false);
        for (uint32_t i = 0; i < arr.Size(); ++i) {
            auto item = arr.GetObjectAt(i);
            WpsPendingSummaryItem row{};
            row.kind = std::wstring(item.GetNamedString(L"kind"));
            row.id = std::wstring(item.GetNamedString(L"id"));
            row.path = std::wstring(item.GetNamedString(L"path"));
            if (row.id.empty() || row.path.empty() || (row.kind != L"upload-revision" &&
                row.kind != L"remote-namespace" && row.kind != L"local-replace"))
                throw winrt::hresult_invalid_argument();
            row.size = static_cast<std::uint64_t>(item.GetNamedNumber(L"size", 0.0));
            row.isUpdate = item.GetNamedBoolean(L"is_update", false);
            outItems.push_back(std::move(row));
        }
        return true;
    } catch (...) {
        reviewDigest.clear();
        outItems.clear();
        hasClearable = false;
        hasLocalReplace = false;
        return false;
    }
}

void conflict_decision_render_wps_pending_summary_rows() {
    std::vector<std::wstring> rows;
    if (!conflictDecisionWpsPendingReadable) {
        rows.push_back(conflict_decision_tr(
            L"Could not read the pending records. Check the workspace and index before retrying.",
            L"暂时无法读取待确认记录，请检查工作区和索引后重试。"));
    } else if (conflictDecisionWpsPendingItems.empty()) {
        rows.push_back(conflict_decision_tr(
            L"No stuck upload-revision or rename/move records found in wps-sync.db.",
            L"wps-sync.db 中未发现卡住的未确认上传或重命名/移动记录。"));
    } else {
        rows.push_back(conflict_decision_tr(
            L"Detected " + std::to_wstring(conflictDecisionWpsPendingItems.size()) +
                L" pending reconciliation record(s):",
            L"检测到 " + std::to_wstring(conflictDecisionWpsPendingItems.size()) +
                L" 条卡住的待确认记录："));
        for (auto const& it : conflictDecisionWpsPendingItems) {
            std::wstring label = (it.kind == L"upload-revision")
                ? conflict_decision_tr(L"[Unconfirmed upload] ", L"[未确认上传] ")
                : (it.kind == L"remote-namespace")
                    ? conflict_decision_tr(L"[Unconfirmed rename/move] ", L"[未确认重命名/移动] ")
                    : conflict_decision_tr(L"[Local replacement] ", L"[本地替换待结算] ");
            std::wstring line = label + it.path;
            if (it.size > 0) line += L" (" + conflict_decision_format_bytes(it.size) + L")";
            rows.push_back(std::move(line));
        }
    }
    conflict_decision_populate_result_rows(rows);
}

winrt::fire_and_forget conflict_decision_refresh_wps_pending_async(bool fromExplorer=false) {
    if (conflictDecisionWpsPendingBusy || quitting || rebuilding) co_return;
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    if (resolvedRoot.empty() || resolvedState.empty()) co_return;
    conflictDecisionWpsPendingBusy = true;
    auto weak = get_weak();
    winrt::apartment_context uiCtx;
    ConflictDecisionExecOutput exec{};
    co_await winrt::resume_background();
    exec = conflict_decision_pending_command(resolvedRoot, resolvedState);
    co_await uiCtx;
    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionWpsPendingBusy = false;
    if (self->conflict_decision_resolve_workspace_paths() != std::make_pair(resolvedRoot, resolvedState)) {
        self->conflict_decision_sync_from_app();
        co_return;
    }
    self->conflictDecisionWpsPendingChecked = true;
    self->conflictDecisionWpsPendingRoot = resolvedRoot;
    self->conflictDecisionWpsPendingState = resolvedState;
    self->conflictDecisionWpsPendingItems.clear();
    self->conflictDecisionWpsReviewDigest.clear();
    self->conflictDecisionWpsPendingHasClearable = false;
    self->conflictDecisionWpsPendingHasLocalReplace = false;
    self->conflictDecisionWpsPendingReadable = exec.ok &&
        conflict_decision_parse_wps_pending_json(
            exec.rawStdout,
            self->conflictDecisionWpsPendingItems,
            self->conflictDecisionWpsPendingHasClearable,
            self->conflictDecisionWpsPendingHasLocalReplace,
            self->conflictDecisionWpsReviewDigest);
    if(fromExplorer){
        if(self->can_decide_missing()||self->can_review_files()||self->has_sync_attention()){
            self->show_sync_diagnostics_dialog();
            co_return;
        }
        if(!self->conflictDecisionWpsPendingReadable||self->conflictDecisionWpsPendingItems.empty()){
            self->settings_message(self->conflictDecisionWpsPendingReadable?
                (ui::chinese()?L"没有待处理的冲突或上传。":L"No conflicts or uploads are pending."):
                (ui::chinese()?L"暂时无法读取待处理项，请重试。":L"Pending items are unavailable. Try again."),
                self->conflictDecisionWpsPendingReadable?1:2);
            co_return;
        }
        self->conflict_decision_sync_from_app();
        if(self->conflictDecisionCard)self->conflictDecisionCard.StartBringIntoView();
    }
    if (self->conflictDecisionRoute.situation ==
            conflict_pending_decision_route::SituationKind::wps_reconcile_pending &&
        !self->conflictDecisionBusy &&
        self->conflictDecisionLastInspect.outcome ==
            conflict_pending_decision_route::WpsInspectOutcome::not_inspected) {
        self->conflict_decision_render_wps_pending_summary_rows();
    }
    self->conflict_decision_apply_button_visibility_and_state();
}

winrt::Windows::Foundation::IAsyncOperation<bool> conflict_decision_confirm_pending_clear(
    Window owner, std::vector<WpsPendingSummaryItem> items) {
    auto lifetime = get_strong();
    try {
        if (!owner || !owner.Content() || items.empty()) co_return false;
        auto contentRoot = owner.Content().try_as<FrameworkElement>();
        if (!contentRoot || !contentRoot.XamlRoot()) co_return false;
        ModalDialogGuard modal{modalDialogOpen};
        if (!modal) co_return false;
        ContentDialog dialog;
        dialog.XamlRoot(contentRoot.XamlRoot());
        dialog.RequestedTheme(contentRoot.ActualTheme());
        dialog.Title(box_value(hstring(conflict_decision_tr(
            L"Clear pending records for the entire workspace?",
            L"清理整个工作区的待确认记录？"))));
        dialog.PrimaryButtonText(hstring(conflict_decision_tr(
            L"Clear & resume sync",
            L"确认清理并继续同步")));
        dialog.CloseButtonText(ui::htr(L"Cancel"));
        dialog.DefaultButton(ContentDialogButton::Close);
        StackPanel body;
        body.Spacing(8);
        auto intro = raw_text(hstring(conflict_decision_tr(
            L"This clears all unconfirmed uploads and rename/move records in this workspace and attempts to delete the corresponding private upload archives. Local files, cloud files, confirmed baselines and pending local replacements are kept. Sync will recheck the files and may upload again.",
            L"将清除此工作区全部未确认的上传、重命名和移动记录，并尝试删除对应的私有上传归档。保留本地文件、云端文件、已确认的索引基线和待结算的本地替换记录。恢复同步后会重新核对文件，可能再次上传。")), 12);
        intro.TextWrapping(TextWrapping::Wrap);
        body.Children().Append(intro);
        for (auto const& it : items) {
            if (it.kind == L"local-replace") continue;
            auto row = raw_text(hstring(L"• [" + it.kind + L"] " + it.path), 12);
            row.TextWrapping(TextWrapping::Wrap);
            body.Children().Append(row);
        }
        dialog.Content(dialog_scroll(body, contentRoot, 360.0));
        co_return (co_await dialog.ShowAsync()) == ContentDialogResult::Primary;
    } catch (...) {
        co_return false;
    }
}

winrt::fire_and_forget conflict_decision_clear_wps_pending_async() {
    if (conflictDecisionBusy || modalDialogOpen || quitting || rebuilding) co_return;
    if (!conflictDecisionWpsPendingHasClearable || conflictDecisionWpsReviewDigest.empty()) co_return;
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    if (resolvedRoot.empty() || resolvedState.empty() ||
        resolvedRoot != conflictDecisionWpsPendingRoot || resolvedState != conflictDecisionWpsPendingState) co_return;
    auto weak = get_weak();
    auto reviewDigest = conflictDecisionWpsReviewDigest;
    if (!(co_await conflict_decision_confirm_pending_clear(settings, conflictDecisionWpsPendingItems))) co_return;
    auto selfAfter = weak.get();
    if (!selfAfter || selfAfter->quitting || selfAfter->rebuilding || selfAfter->conflictDecisionBusy ||
        selfAfter->conflict_decision_resolve_workspace_paths() != std::make_pair(resolvedRoot, resolvedState)) co_return;

    selfAfter->conflictDecisionBusy = true;
    selfAfter->conflict_decision_apply_button_visibility_and_state();
    winrt::apartment_context uiCtx;
    if (selfAfter->child != nullptr) {
        selfAfter->hold_automatic_connection();
        selfAfter->stop_agent(false);
        for (int i = 0; i < 30 && selfAfter->child != nullptr; ++i) {
            co_await winrt::resume_after(std::chrono::milliseconds(100));
            co_await uiCtx;
            if (selfAfter->quitting || selfAfter->rebuilding) co_return;
        }
    }
    // Stopping the daemon can yield to a profile switch or a fresh inspection.
    // Reject any stale confirmation before dispatch and consume this review once.
    if (selfAfter->child != nullptr || selfAfter->conflictDecisionWpsPendingBusy ||
        !selfAfter->conflictDecisionWpsPendingReadable ||
        !selfAfter->conflictDecisionWpsPendingHasClearable ||
        selfAfter->conflictDecisionWpsReviewDigest != reviewDigest ||
        selfAfter->conflictDecisionWpsPendingRoot != resolvedRoot ||
        selfAfter->conflictDecisionWpsPendingState != resolvedState ||
        selfAfter->conflict_decision_resolve_workspace_paths() != std::make_pair(resolvedRoot, resolvedState)) {
        selfAfter->conflictDecisionBusy = false;
        selfAfter->conflict_decision_sync_from_app();
        selfAfter->settings_message(selfAfter->conflict_decision_tr(
            L"Disconnect sync and review the current records before clearing.",
            L"请断开同步并重新核对当前记录后再清理。"), 2);
        co_return;
    }
    selfAfter->conflictDecisionWpsReviewDigest.clear();
    selfAfter->conflictDecisionWpsPendingHasClearable = false;
    ConflictDecisionExecOutput exec{};
    co_await winrt::resume_background();
    exec = conflict_decision_pending_command(resolvedRoot, resolvedState, reviewDigest);
    co_await uiCtx;
    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionBusy = false;
    if (self->conflict_decision_resolve_workspace_paths() != std::make_pair(resolvedRoot, resolvedState)) {
        self->conflict_decision_sync_from_app();
        co_return;
    }
    if (exec.ok) {
        self->conflictDecisionWpsAttention = wps_watch_ui::Attention::None;
        self->conflict_decision_reset_wps_inspection_state();
        self->wpsStartup = {};
        self->add_log(self->conflict_decision_tr(
            L"Cleared unconfirmed WPS records. Requesting synchronization.",
            L"已清理 WPS 未确认记录，正在请求恢复同步。"));
        self->settings_message(self->conflict_decision_tr(
            L"Cleared stuck pending records; resuming synchronization.",
            L"已清理卡住的待确认记录，正在恢复同步。"), 0);
        self->safe([self] { self->launch(); }, true);
    } else {
        self->settings_message(self->conflict_decision_tr(
            L"Could not clear this batch. Disconnect sync and review the current records again.",
            L"清理未完成，请断开同步后重新核对当前记录。"), 2);
        self->conflict_decision_refresh_wps_pending_async();
    }
    self->conflict_decision_sync_from_app();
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

void conflict_decision_request_cloud_archive_review(bool active) {
    conflictDecisionCloudArchiveReviewRequested = active;
    conflictDecisionLastCloudScanTick = 0;
    conflict_decision_sync_from_app();
}

static bool conflict_decision_is_ordinary_non_reparse(
    fs::path const& path,
    bool expectDirectory) noexcept {
    const DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return false;
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) return false;
    const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
    return isDir == expectDirectory;
}

static bool conflict_decision_all_ancestors_ordinary(
    fs::path const& rootDir,
    fs::path const& candidate) noexcept {
    if (!conflict_pending_decision_route::is_path_strictly_inside_root(
            rootDir.wstring(), candidate.wstring())) {
        return false;
    }
    if (!conflict_decision_is_ordinary_non_reparse(rootDir, true)) {
        return false;
    }
    std::error_code ec;
    fs::path rel = candidate.lexically_relative(rootDir);
    if (rel.empty()) return false;
    fs::path cur = rootDir;
    for (auto it = rel.begin(); it != rel.end(); ++it) {
        auto nextIt = it;
        ++nextIt;
        if (nextIt == rel.end()) break;
        cur /= *it;
        if (!conflict_decision_is_ordinary_non_reparse(cur, true)) {
            return false;
        }
    }
    return true;
}

static std::wstring conflict_decision_format_bytes(std::uint64_t bytes) {
    wchar_t buf[64]{};
    if (bytes < 1024ull) {
        swprintf_s(buf, L"%llu B", static_cast<unsigned long long>(bytes));
    } else if (bytes < 1024ull * 1024ull) {
        swprintf_s(buf, L"%.1f KiB", static_cast<double>(bytes) / 1024.0);
    } else if (bytes < 1024ull * 1024ull * 1024ull) {
        swprintf_s(buf, L"%.1f MiB", static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else {
        swprintf_s(buf, L"%.2f GiB", static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    }
    return buf;
}

static std::vector<ConflictDecisionCloudItem> conflict_decision_scan_cloud_items(
    fs::path const& rootDir,
    conflict_pending_decision_route::CloudProviderKind provider,
    bool& truncatedOut) {
    using namespace conflict_pending_decision_route;
    truncatedOut = false;
    std::vector<ConflictDecisionCloudItem> items;
    if (provider == CloudProviderKind::other ||
        !is_valid_cli_path_arg(rootDir.wstring()) ||
        !conflict_decision_is_ordinary_non_reparse(rootDir, true)) {
        return items;
    }

    constexpr std::size_t kMaxVisitedEntries = 2048;
    constexpr std::size_t kMaxCollectedItems = 128;
    constexpr int kMaxDepth = 16;
    std::size_t visited = 0;

    auto resolve_original_file = [&](
        ConflictDecisionCloudItem& item,
        fs::path const& conflictParent,
        std::wstring_view maybeTruncatedLeaf) {
        std::error_code ec;
        if (!item.artifact.original_rel_path.empty()) {
            item.resolvedOriginalRelPath = item.artifact.original_rel_path;
            fs::path cand = rootDir / fs::path(item.resolvedOriginalRelPath);
            if (conflict_decision_all_ancestors_ordinary(rootDir, cand) &&
                conflict_decision_is_ordinary_non_reparse(cand, false)) {
                item.fullOriginalPath = cand;
                item.originalExists = true;
                const auto sz = fs::file_size(cand, ec);
                item.originalSize = ec ? 0 : static_cast<std::uint64_t>(sz);
                return;
            }
            item.fullOriginalPath = cand;
        }
        // Handle OneDrive 90-character prefix truncation unambiguously if exact match was absent.
        if (item.artifact.original_name_possibly_truncated &&
            !maybeTruncatedLeaf.empty() &&
            conflict_decision_is_ordinary_non_reparse(conflictParent, true)) {
            fs::path uniqueMatch;
            std::wstring uniqueRel;
            int matches = 0;
            for (auto const& sib : fs::directory_iterator(conflictParent, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) break;
                const auto sibPath = sib.path();
                if (!conflict_decision_is_ordinary_non_reparse(sibPath, false)) continue;
                const auto sibName = sibPath.filename().wstring();
                if (sibName.size() <= maybeTruncatedLeaf.size()) continue;
                if (sibName.compare(0, maybeTruncatedLeaf.size(), maybeTruncatedLeaf) != 0) continue;
                const auto sibRel = sibPath.lexically_relative(rootDir).generic_wstring();
                if (parse_workspace_conflict_copy(provider, sibRel).valid()) continue;
                if (!is_safe_workspace_data_rel_path(sibRel)) continue;
                uniqueMatch = sibPath;
                uniqueRel = sibRel;
                ++matches;
                if (matches > 1) break;
            }
            if (matches == 1) {
                item.resolvedOriginalRelPath = uniqueRel;
                item.fullOriginalPath = uniqueMatch;
                item.originalExists = true;
                ec.clear();
                const auto sz = fs::file_size(uniqueMatch, ec);
                item.originalSize = ec ? 0 : static_cast<std::uint64_t>(sz);
            }
        }
    };

    // 1. Bounded non-reparse walk of workspace data tree for active conflict copies.
    {
        std::vector<std::pair<fs::path, int>> stack;
        stack.emplace_back(rootDir, 0);
        while (!stack.empty() && items.size() < kMaxCollectedItems) {
            auto [dir, depth] = std::move(stack.back());
            stack.pop_back();
            std::error_code ec;
            for (auto const& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) break;
                if (++visited > kMaxVisitedEntries) {
                    truncatedOut = true;
                    break;
                }
                const auto p = entry.path();
                const DWORD attrs = GetFileAttributesW(p.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    continue;
                }
                const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                const auto name = p.filename().wstring();
                if (depth == 0 && cloud_detail::ascii_iequals(name, work_dir_name)) {
                    continue;
                }
                if (isDir) {
                    if (depth + 1 < kMaxDepth) {
                        stack.emplace_back(p, depth + 1);
                    }
                    continue;
                }
                const auto rel = p.lexically_relative(rootDir).generic_wstring();
                auto parsed = parse_workspace_conflict_copy(provider, rel);
                if (!parsed.valid()) continue;
                ConflictDecisionCloudItem item{};
                item.artifact = std::move(parsed);
                item.fullArtifactPath = p;
                item.relArtifactPath = rel;
                item.artifactExists = true;
                std::error_code szEc;
                const auto sz = fs::file_size(p, szEc);
                item.artifactSize = szEc ? 0 : static_cast<std::uint64_t>(sz);
                std::wstring_view truncPrefix;
                if (item.artifact.original_name_possibly_truncated && name.size() >= 90) {
                    truncPrefix = std::wstring_view(name).substr(0, 90);
                }
                resolve_original_file(item, p.parent_path(), truncPrefix);
                items.push_back(std::move(item));
                if (items.size() >= kMaxCollectedItems) {
                    truncatedOut = true;
                    break;
                }
            }
            if (truncatedOut) break;
        }
    }

    // 2. Bounded non-reparse walk of <root>\.cloudsync-work for local recovery archives.
    const fs::path workDir = rootDir / fs::path(work_dir_name);
    if (items.size() < kMaxCollectedItems &&
        conflict_decision_is_ordinary_non_reparse(workDir, true)) {
        std::size_t workVisited = 0;
        constexpr std::size_t kMaxWorkVisited = 1024;
        std::vector<std::pair<fs::path, int>> stack;
        stack.emplace_back(workDir, 0);
        while (!stack.empty() && items.size() < kMaxCollectedItems) {
            auto [dir, depth] = std::move(stack.back());
            stack.pop_back();
            std::error_code ec;
            for (auto const& entry : fs::directory_iterator(dir, fs::directory_options::skip_permission_denied, ec)) {
                if (ec) break;
                if (++workVisited > kMaxWorkVisited) {
                    truncatedOut = true;
                    break;
                }
                const auto p = entry.path();
                const DWORD attrs = GetFileAttributesW(p.c_str());
                if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
                    continue;
                }
                const bool isDir = (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0;
                const auto name = p.filename().wstring();
                if (depth == 0) {
                    // Never descend into internal index or lock/download staging artifacts.
                    if (cloud_detail::ascii_iequals(name, L"index") ||
                        cloud_detail::ascii_iequals(name, L"instance.lock")) {
                        continue;
                    }
                    if (isDir) {
                        const bool knownArchiveDir =
                            (provider == CloudProviderKind::onedrive && name.starts_with(L"onedrive-previous-")) ||
                            (provider == CloudProviderKind::google_drive && name.starts_with(L"google-drive-previous-")) ||
                            name.starts_with(L"conflict-decision-archive-");
                        if (!knownArchiveDir) continue;
                    }
                }
                if (isDir) {
                    if (depth + 1 < kMaxDepth) {
                        stack.emplace_back(p, depth + 1);
                    }
                    continue;
                }
                const auto relInWork = p.lexically_relative(workDir).generic_wstring();
                auto parsed = parse_work_archive_entry(provider, relInWork);
                if (!parsed.valid()) continue;
                ConflictDecisionCloudItem item{};
                item.artifact = std::move(parsed);
                item.fullArtifactPath = p;
                item.relArtifactPath = std::wstring(work_dir_name) + L"/" + relInWork;
                item.artifactExists = true;
                std::error_code szEc;
                const auto sz = fs::file_size(p, szEc);
                item.artifactSize = szEc ? 0 : static_cast<std::uint64_t>(sz);
                resolve_original_file(item, fs::path{}, L"");
                items.push_back(std::move(item));
                if (items.size() >= kMaxCollectedItems) {
                    truncatedOut = true;
                    break;
                }
            }
            if (truncatedOut) break;
        }
    }

    // Sort active conflict copies ahead of .cloudsync-work archives for clearest decision order.
    std::stable_sort(items.begin(), items.end(), [](ConflictDecisionCloudItem const& a, ConflictDecisionCloudItem const& b) {
        if (a.artifact.is_conflict_copy() != b.artifact.is_conflict_copy()) {
            return a.artifact.is_conflict_copy();
        }
        return a.relArtifactPath < b.relArtifactPath;
    });
    return items;
}

winrt::fire_and_forget conflict_decision_scan_cloud_items_async(
    fs::path resolvedRoot,
    int currentMode,
    int capturedPanelState,
    std::uint64_t scanGen,
    bool announceRecheck) {
    using namespace conflict_pending_decision_route;
    auto weak = get_weak();
    winrt::apartment_context uiCtx;

    const auto provider = provider_kind_for_mode(currentMode);
    if (provider == CloudProviderKind::other || resolvedRoot.empty()) {
        co_return;
    }

    conflictDecisionCloudScanInFlight = true;
    conflict_decision_apply_button_visibility_and_state();
    std::vector<ConflictDecisionCloudItem> scannedItems;
    bool scannedTruncated = false;

    co_await winrt::resume_background();
    try {
        scannedItems = conflict_decision_scan_cloud_items(resolvedRoot, provider, scannedTruncated);
    } catch (...) {
        scannedItems.clear();
        scannedTruncated = false;
    }
    co_await uiCtx;

    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionCloudScanInFlight = false;

    if (scanGen == self->conflictDecisionCloudScanGen) {
        std::wstring previouslySelectedRel;
        if (self->conflictDecisionSelectedCloudIndex >= 0 &&
            static_cast<std::size_t>(self->conflictDecisionSelectedCloudIndex) < self->conflictDecisionCloudItems.size()) {
            previouslySelectedRel =
                self->conflictDecisionCloudItems[static_cast<std::size_t>(self->conflictDecisionSelectedCloudIndex)].relArtifactPath;
        }

        self->conflictDecisionCloudItems = std::move(scannedItems);
        self->conflictDecisionCloudScanTruncated = scannedTruncated;
        self->conflictDecisionLastCloudScanRoot = resolvedRoot;
        self->conflictDecisionLastCloudScanMode = currentMode;
        self->conflictDecisionLastCloudScanPanelState = capturedPanelState;
        self->conflictDecisionLastCloudScanTick = GetTickCount64();

        if (self->conflictDecisionCloudItems.empty()) {
            self->conflictDecisionSelectedCloudIndex = -1;
        } else {
            int restoredIdx = 0;
            if (!previouslySelectedRel.empty()) {
                for (std::size_t i = 0; i < self->conflictDecisionCloudItems.size(); ++i) {
                    if (self->conflictDecisionCloudItems[i].relArtifactPath == previouslySelectedRel) {
                        restoredIdx = static_cast<int>(i);
                        break;
                    }
                }
            }
            self->conflictDecisionSelectedCloudIndex = restoredIdx;
        }

        if (announceRecheck) {
            std::size_t conflictCount = 0;
            std::size_t archiveCount = 0;
            for (auto const& item : self->conflictDecisionCloudItems) {
                if (item.artifact.is_conflict_copy()) ++conflictCount;
                if (item.artifact.is_work_archive()) ++archiveCount;
            }
            self->conflictDecisionLastCloudActionNotice = self->conflict_decision_tr(
                L"Read-only rescan completed (no files or index modified; not global sync success): " +
                    std::to_wstring(conflictCount) + L" conflict copy item(s), " +
                    std::to_wstring(archiveCount) + L" .cloudsync-work archive(s).",
                L"只读重新扫描已完成（未修改任何文件或索引，不代表全局同步成功）：共发现 " +
                    std::to_wstring(conflictCount) + L" 个冲突副本、" +
                    std::to_wstring(archiveCount) + L" 个 .cloudsync-work 归档。");
            self->add_log(self->conflictDecisionLastCloudActionNotice);
        }

        auto facts = self->conflict_decision_collect_facts();
        self->conflictDecisionRoute = conflict_pending_decision_route::classify(facts);
        const bool isCloudDecision =
            self->conflictDecisionRoute.situation ==
                conflict_pending_decision_route::SituationKind::google_drive_conflict_pending ||
            self->conflictDecisionRoute.situation ==
                conflict_pending_decision_route::SituationKind::onedrive_conflict_pending;
        if (isCloudDecision && !self->conflictDecisionBusy) {
            if (!self->conflictDecisionCloudItems.empty()) {
                self->conflict_decision_render_cloud_item_rows();
            } else if (self->conflictDecisionResultList) {
                self->conflictDecisionUpdatingList = true;
                self->conflictDecisionResultList.Items().Clear();
                self->conflictDecisionResultList.Visibility(Visibility::Collapsed);
                self->conflictDecisionUpdatingList = false;
                self->conflictDecisionCopyableSummary.clear();
            }
        }
        self->conflict_decision_apply_button_visibility_and_state();
    } else if (!self->conflictDecisionCloudScanRescanQueued) {
        self->conflict_decision_apply_button_visibility_and_state();
    }

    if (self->conflictDecisionCloudScanRescanQueued) {
        self->conflictDecisionCloudScanRescanQueued = false;
        fs::path queuedRoot = std::move(self->conflictDecisionQueuedScanRoot);
        const int queuedMode = self->conflictDecisionQueuedScanMode;
        const bool queuedAnnounce = self->conflictDecisionQueuedAnnounceRecheck;
        self->conflictDecisionQueuedAnnounceRecheck = false;
        if (provider_kind_for_mode(queuedMode) != CloudProviderKind::other && !queuedRoot.empty()) {
            const std::uint64_t nextGen = ++self->conflictDecisionCloudScanGen;
            self->conflict_decision_scan_cloud_items_async(
                std::move(queuedRoot), queuedMode, self->panelStatusState, nextGen, queuedAnnounce);
        }
    }
}

void conflict_decision_refresh_cloud_items_if_needed(
    fs::path const& resolvedRoot,
    int currentMode,
    bool forceScan,
    bool announceRecheck = false) {
    using namespace conflict_pending_decision_route;
    const auto provider = provider_kind_for_mode(currentMode);
    if (provider == CloudProviderKind::other || resolvedRoot.empty()) {
        ++conflictDecisionCloudScanGen;
        conflictDecisionCloudScanRescanQueued = false;
        conflictDecisionQueuedAnnounceRecheck = false;
        conflictDecisionCloudItems.clear();
        conflictDecisionSelectedCloudIndex = -1;
        conflictDecisionLastCloudScanRoot.clear();
        conflictDecisionLastCloudScanMode = -1;
        conflictDecisionLastCloudScanPanelState = -1;
        conflictDecisionLastCloudScanTick = 0;
        conflictDecisionCloudScanTruncated = false;
        conflictDecisionLastCloudActionNotice.clear();
        return;
    }

    const ULONGLONG now = GetTickCount64();
    const bool workspaceSwitched =
        resolvedRoot != conflictDecisionLastCloudScanRoot ||
        currentMode != conflictDecisionLastCloudScanMode;
    const bool contextChanged =
        workspaceSwitched ||
        panelStatusState != conflictDecisionLastCloudScanPanelState;
    const bool stale =
        conflictDecisionLastCloudScanTick == 0 ||
        (now >= conflictDecisionLastCloudScanTick && (now - conflictDecisionLastCloudScanTick) >= 5000ull);

    if (workspaceSwitched) {
        ++conflictDecisionCloudScanGen;
        conflictDecisionCloudItems.clear();
        conflictDecisionSelectedCloudIndex = -1;
        conflictDecisionCloudScanTruncated = false;
        conflictDecisionLastCloudActionNotice.clear();
        conflictDecisionLastCloudScanRoot = resolvedRoot;
        conflictDecisionLastCloudScanMode = currentMode;
        conflictDecisionLastCloudScanTick = 0;
    }

    if (!forceScan && !contextChanged && !stale) {
        return;
    }

    if (conflictDecisionCloudScanInFlight) {
        conflictDecisionCloudScanRescanQueued = true;
        conflictDecisionQueuedScanRoot = resolvedRoot;
        conflictDecisionQueuedScanMode = currentMode;
        conflictDecisionQueuedAnnounceRecheck =
            conflictDecisionQueuedAnnounceRecheck || announceRecheck;
        return;
    }

    const std::uint64_t scanGen = ++conflictDecisionCloudScanGen;
    conflict_decision_scan_cloud_items_async(
        resolvedRoot, currentMode, panelStatusState, scanGen, announceRecheck);
}

ConflictDecisionCloudItem const* conflict_decision_selected_cloud_item() const noexcept {
    if (conflictDecisionSelectedCloudIndex < 0 ||
        static_cast<std::size_t>(conflictDecisionSelectedCloudIndex) >= conflictDecisionCloudItems.size()) {
        return nullptr;
    }
    return &conflictDecisionCloudItems[static_cast<std::size_t>(conflictDecisionSelectedCloudIndex)];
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
    f.workspace_mode = currentMode;
    f.supports_version_history = (currentMode == 2 || currentMode == 3);

    // Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) conflict / .cloudsync-work archive facts.
    const auto cloudProvider = provider_kind_for_mode(currentMode);
    if (cloudProvider != CloudProviderKind::other) {
        f.cloud_conflict_or_pending_error =
            is_cloud_provider_conflict_or_pending_detail(cloudProvider, panelStatusDetail) ||
            is_cloud_provider_conflict_or_pending_detail(cloudProvider, panelStatusTitle);
        f.cloud_recovery_archive_review_requested = conflictDecisionCloudArchiveReviewRequested;
        for (auto const& item : conflictDecisionCloudItems) {
            if (item.artifact.is_conflict_copy()) f.has_cloud_conflict_copies = true;
            if (item.artifact.is_work_archive()) f.has_cloud_work_archives = true;
        }
        if (auto const* sel = conflict_decision_selected_cloud_item()) {
            f.has_selected_conflict_item = true;
            f.selected_item_is_conflict_copy = sel->artifact.is_conflict_copy();
            f.selected_item_is_work_archive = sel->artifact.is_work_archive();
            f.selected_item_has_original_file = sel->originalExists;
            f.selected_item_has_known_original_path = !sel->resolvedOriginalRelPath.empty();
            f.selected_item_has_artifact_file = sel->artifactExists;
        }
    }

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
        (conflictDecisionWpsPendingChecked && conflictDecisionWpsPendingReadable &&
         !conflictDecisionWpsPendingItems.empty() && conflictDecisionWpsPendingRoot == resolvedRoot &&
         conflictDecisionWpsPendingState == resolvedState) ||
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
    DWORD timeoutMs = 120000,
    std::atomic<bool> const* cancel = nullptr) {
    ConflictDecisionExecOutput out{};
    auto exe = executable_dir() / L"cloudsync.exe";
    std::error_code ec;
    if (!fs::is_regular_file(exe, ec) || ec) {
        out.diag = L"companion-cloudsync-missing";
        return out;
    }

    const bool readOnly = subcommandArgs.starts_with(L"wps-pending-inspect ") ||
                          subcommandArgs.starts_with(L"wps-local-replace-inspect ");
    decision_process::Environment env(child_environment(L""));
    decision_process::Capture capture(exe, subcommandArgs, env, timeoutMs,
        conflict_pending_decision_route::max_cli_json_bytes, readOnly, cancel);
    out.diag = capture.transport_error();
    if (!out.diag.empty()) return out;
    out.exitCode = capture.result.exit_code;
    out.ok = capture.result.ok();
    if (out.ok) out.rawStdout.swap(capture.result.stdout_bytes);
    else out.diag = L"non_zero_exit";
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

void conflict_decision_populate_result_rows(std::vector<std::wstring> const& rows, int selectIndex = -1) {
    conflictDecisionCopyableSummary.clear();
    if (!conflictDecisionResultList) return;
    conflictDecisionUpdatingList = true;
    conflictDecisionResultList.Items().Clear();
    for (std::size_t i = 0; i < rows.size(); ++i) {
        if (i > 0) conflictDecisionCopyableSummary += L"\r\n";
        conflictDecisionCopyableSummary += rows[i];

        auto rowText = raw_text(hstring(rows[i]), 12);
        rowText.TextWrapping(TextWrapping::Wrap);
        rowText.IsTextSelectionEnabled(true);
        conflictDecisionResultList.Items().Append(rowText);
    }
    if (selectIndex >= 0 && static_cast<std::size_t>(selectIndex) < rows.size()) {
        conflictDecisionResultList.SelectedIndex(selectIndex);
    }
    conflictDecisionUpdatingList = false;
    const bool hasRows = !rows.empty();
    conflictDecisionResultList.Visibility(hasRows ? Visibility::Visible : Visibility::Collapsed);
    if (conflictDecisionCopyResultBtn) {
        conflictDecisionCopyResultBtn.Visibility(hasRows ? Visibility::Visible : Visibility::Collapsed);
        conflictDecisionCopyResultBtn.IsEnabled(!conflictDecisionBusy && hasRows);
    }
}

void conflict_decision_render_cloud_item_rows() {
    using namespace conflict_pending_decision_route;
    std::vector<std::wstring> rows;
    rows.reserve(conflictDecisionCloudItems.size());
    for (auto const& item : conflictDecisionCloudItems) {
        std::wstring line;
        switch (item.artifact.kind) {
        case CloudArtifactKind::onedrive_conflict_copy:
            line += conflict_decision_tr(L"[OneDrive conflict copy] ", L"[OneDrive 冲突副本] ");
            break;
        case CloudArtifactKind::onedrive_work_previous_archive:
            line += conflict_decision_tr(L"[.cloudsync-work previous version] ", L"[.cloudsync-work 覆盖前归档] ");
            break;
        case CloudArtifactKind::google_drive_conflict_copy:
            line += conflict_decision_tr(L"[Google Drive conflict copy] ", L"[Google Drive 冲突副本] ");
            break;
        case CloudArtifactKind::google_drive_work_backup_file:
            line += conflict_decision_tr(L"[.cloudsync-work retained backup] ", L"[.cloudsync-work 保留副本] ");
            break;
        case CloudArtifactKind::google_drive_work_previous_archive:
            line += conflict_decision_tr(L"[.cloudsync-work previous version] ", L"[.cloudsync-work 覆盖前归档] ");
            break;
        case CloudArtifactKind::conflict_decision_archive:
            line += conflict_decision_tr(L"[.cloudsync-work decision archive] ", L"[.cloudsync-work 决策归档] ");
            break;
        case CloudArtifactKind::none:
            break;
        }
        if (!item.resolvedOriginalRelPath.empty()) {
            line += conflict_decision_tr(L"Original: ", L"原路径：") + item.resolvedOriginalRelPath;
            line += item.originalExists
                ? (L" (" + conflict_decision_format_bytes(item.originalSize) + L")")
                : conflict_decision_tr(L" (not present locally)", L"（本地当前不存在）");
            line += L" | ";
        }
        line += conflict_decision_tr(L"Copy: ", L"副本：") + item.relArtifactPath +
            L" (" + conflict_decision_format_bytes(item.artifactSize) + L")";
        rows.push_back(std::move(line));
    }
    conflict_decision_populate_result_rows(rows, conflictDecisionSelectedCloudIndex);
}

std::wstring conflict_decision_localize_win32_error(std::wstring_view codeText) const {
    if (codeText == L"32" || codeText == L"33") {
        return conflict_decision_tr(L"file is in use by another app", L"文件正被其他程序占用");
    }
    if (codeText == L"5") {
        return conflict_decision_tr(L"access denied", L"拒绝访问");
    }
    if (codeText == L"2" || codeText == L"3") {
        return conflict_decision_tr(L"file or folder not found", L"文件或目录不存在");
    }
    if (codeText == L"183" || codeText == L"80") {
        return conflict_decision_tr(L"destination file already exists", L"目标位置已存在同名文件");
    }
    if (codeText == L"112") {
        return conflict_decision_tr(L"not enough disk space", L"磁盘空间不足");
    }
    if (codeText == L"206") {
        return conflict_decision_tr(L"file path is too long", L"文件路径过长");
    }
    return conflict_decision_tr(
        L"system error " + std::wstring(codeText),
        L"系统错误 " + std::wstring(codeText));
}

std::wstring conflict_decision_localize_diag_code(std::wstring_view code) const {
    // WPS inspect/settle diagnostic codes
    if (code == L"non_zero_exit") {
        return conflict_decision_tr(L"companion CLI exited with an error", L"配套命令行程序异常退出");
    }
    if (code == L"empty_or_non_json") {
        return conflict_decision_tr(L"no structured output received", L"未收到结构化结果输出");
    }
    if (code == L"malformed_json") {
        return conflict_decision_tr(L"malformed structured response", L"返回结果格式无效");
    }
    if (code == L"missing_status" || code == L"unknown_status" || code == L"unrecognized_status") {
        return conflict_decision_tr(L"unrecognized status", L"无法识别的状态");
    }
    if (code == L"missing_safety_flags" || code == L"unexpected_mutation_flag") {
        return conflict_decision_tr(L"safety verification failed", L"安全标志核验未通过");
    }
    if (code == L"no_pending_replacement") {
        return conflict_decision_tr(L"no pending replacement", L"无待处理替换项");
    }
    if (code == L"pending_settle_eligible") {
        return conflict_decision_tr(L"eligible for explicit settlement", L"满足显式结算条件");
    }
    if (code == L"not_published_candidate" || code == L"missing_proposed_baseline" || code == L"pending_not_settleable") {
        return conflict_decision_tr(L"retained pending item (not settleable)", L"已保留待处理项（暂不可结算）");
    }
    if (code == L"incomplete_pending_schema" || code == L"invalid_pending_field" || code == L"invalid_proposed_digest") {
        return conflict_decision_tr(L"incomplete or invalid inspection data", L"检查数据不完整或无效");
    }
    if (code == L"review_not_eligible") {
        return conflict_decision_tr(L"reviewed item is not settleable", L"所审阅条目不满足结算条件");
    }
    if (code == L"incomplete_or_unexpected_settle_schema" || code == L"settle_receipt_mismatch") {
        return conflict_decision_tr(L"settlement receipt could not be verified", L"结算回执核验未通过");
    }
    if (code == L"settled_existing_publication") {
        return conflict_decision_tr(L"settled existing publication", L"已完成已发布项结算");
    }
    if (code == L"invalid_workspace_paths") {
        return conflict_decision_tr(L"workspace paths are invalid", L"工作区路径无效");
    }
    if (code == L"inspect-exec-exception" || code == L"settle-exec-exception") {
        return conflict_decision_tr(L"unexpected error while running command", L"执行命令时发生意外错误");
    }
    if (code == L"companion-cloudsync-missing") {
        return conflict_decision_tr(L"cloudsync.exe was not found", L"未找到配套程序 cloudsync.exe");
    }
    if (code == L"mutation-uncertain" || code == L"child-cancelled") {
        return conflict_decision_tr(L"Result unconfirmed. Check the current records before another action.", L"结果未确认，请先核对当前记录再操作。");
    }
    if (code == L"child-timeout") {
        return conflict_decision_tr(L"command timed out", L"命令执行超时");
    }
    if (code == L"output-too-large") {
        return conflict_decision_tr(L"command output exceeded size limit", L"命令输出超出大小限制");
    }
    if (code == L"pipe-failed" || code == L"pipe-read-failed" || code == L"nul-input-failed" ||
        code == L"attr-size-failed" || code == L"attr-init-failed" || code == L"attr-update-failed") {
        return conflict_decision_tr(L"failed to communicate with companion process", L"与配套进程通信失败");
    }
    if (code.starts_with(L"child-spawn-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(12));
        return conflict_decision_tr(L"failed to start cloudsync.exe: " + err, L"无法启动 cloudsync.exe：" + err);
    }

    // Cloud resolution plan diagnostic codes
    if (code == L"invalid_root_dir") {
        return conflict_decision_tr(L"workspace folder is invalid", L"同步根目录无效");
    }
    if (code == L"invalid_artifact_rel_path" || code == L"artifact_outside_root") {
        return conflict_decision_tr(L"selected file is outside the workspace", L"选中文件不在工作区范围内");
    }
    if (code == L"invalid_copy_out_dir") {
        return conflict_decision_tr(L"destination folder path is invalid", L"目标文件夹路径无效");
    }
    if (code == L"copy_out_inside_sync_root" || code == L"copy_out_equals_sync_root") {
        return conflict_decision_tr(L"destination must be outside the sync folder", L"目标文件夹必须位于同步根目录之外");
    }
    if (code == L"invalid_copy_out_filename" || code == L"copy_out_target_escape") {
        return conflict_decision_tr(L"invalid output file name", L"输出文件名无效");
    }
    if (code == L"invalid_archive_batch_id" || code == L"unsafe_archive_destination") {
        return conflict_decision_tr(L"invalid archive path", L"归档路径无效");
    }
    if (code == L"archive_already_in_work_dir") {
        return conflict_decision_tr(L"file is already archived in .cloudsync-work", L"该文件已在 .cloudsync-work 归档目录中");
    }
    if (code == L"missing_cloud_original") {
        return conflict_decision_tr(L"original cloud file is missing locally", L"本地不存在对应的云端原文件");
    }
    if (code == L"missing_or_unsafe_original_path" || code == L"original_outside_root") {
        return conflict_decision_tr(L"original file path is unknown or invalid", L"原文件路径未知或无效");
    }
    if (code == L"source_equals_target") {
        return conflict_decision_tr(L"source and destination are the same file", L"源文件和目标文件相同");
    }

    // Safe local resolution execution errors
    if (code == L"invalid-plan") {
        return conflict_decision_tr(L"resolution plan is invalid", L"决策方案无效");
    }
    if (code == L"root-unavailable") {
        return conflict_decision_tr(L"workspace folder is unavailable", L"同步根目录不可访问");
    }
    if (code == L"source-invalid-or-reparse" || code == L"conflict-copy-invalid-or-reparse" ||
        code == L"local-copy-invalid-or-reparse" || code == L"original-invalid-or-reparse") {
        return conflict_decision_tr(L"file is missing or is a symbolic link", L"目标文件不存在或为符号链接");
    }
    if (code == L"anchor-dir-invalid" || code == L"dir-reparse-or-non-dir" || code == L"inspect-dir-reparse") {
        return conflict_decision_tr(L"target folder is invalid or a symbolic link", L"目标目录无效或为符号链接");
    }
    if (code == L"inspect-dir-create-failed") {
        return conflict_decision_tr(L"could not create destination folder", L"无法创建目标文件夹");
    }
    if (code == L"inspect-target-already-exists" || code == L"archive-target-exists" || code == L"original-target-occupied") {
        return conflict_decision_tr(L"a file already exists at the destination", L"目标位置已存在同名文件");
    }
    if (code == L"resolution-exception") {
        return conflict_decision_tr(L"unexpected file operation error", L"文件操作发生意外错误");
    }
    if (code.starts_with(L"archive-original-failed-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(24));
        return conflict_decision_tr(
            L"could not archive original file (" + err + L")",
            L"归档原文件失败（" + err + L"）");
    }
    if (code.starts_with(L"archive-move-failed-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(20));
        return conflict_decision_tr(
            L"could not archive conflict copy (" + err + L")",
            L"归档冲突副本失败（" + err + L"）");
    }
    if (code.starts_with(L"promote-failed-rolled-back-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(27));
        return conflict_decision_tr(
            L"could not replace target file; original was safely restored (" + err + L")",
            L"恢复副本失败，原文件已安全回滚（" + err + L"）");
    }
    if (code.starts_with(L"promote-failed-original-archived-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(33));
        return conflict_decision_tr(
            L"could not replace target file; original remains safely archived in .cloudsync-work (" + err + L")",
            L"恢复副本失败，原文件仍安全保存在 .cloudsync-work（" + err + L"）");
    }
    if (code.starts_with(L"promote-failed-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(15));
        return conflict_decision_tr(
            L"could not write target file (" + err + L")",
            L"写入目标文件失败（" + err + L"）");
    }
    if (code.starts_with(L"copy-out-failed-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(16));
        return conflict_decision_tr(
            L"could not copy file out (" + err + L")",
            L"复制文件失败（" + err + L"）");
    }
    if (code.starts_with(L"mkdir-failed-")) {
        auto err = conflict_decision_localize_win32_error(code.substr(13));
        return conflict_decision_tr(
            L"could not create archive folder (" + err + L")",
            L"创建归档目录失败（" + err + L"）");
    }
    return std::wstring(code);
}

std::wstring conflict_decision_localize_wps_status(std::string_view raw) const {
    if (raw.empty()) return conflict_decision_tr(L"(unavailable)", L"（不可用）");
    if (raw == "pending_replacement_retained") {
        return conflict_decision_tr(L"Pending replacement retained", L"已保留待处理替换项");
    }
    if (raw == "no_pending_replacement" || raw == "no_pending") {
        return conflict_decision_tr(L"No pending replacement", L"无待处理替换项");
    }
    if (raw == "settled_existing_publication") {
        return conflict_decision_tr(L"Settled existing publication", L"已完成已发布项结算");
    }
    return widen_text(std::string(raw));
}

std::wstring conflict_decision_localize_wps_phase(std::string_view raw) const {
    if (raw == "published") return conflict_decision_tr(L"published", L"已发布");
    if (raw == "staged") return conflict_decision_tr(L"staged", L"已暂存");
    if (raw == "quarantined") return conflict_decision_tr(L"quarantined", L"已隔离");
    if (raw == "downloaded") return conflict_decision_tr(L"downloaded", L"已下载");
    return widen_text(std::string(raw));
}

std::wstring conflict_decision_localize_wps_slot_status(std::string_view raw) const {
    if (raw == "recorded_download") return conflict_decision_tr(L"recorded download", L"已记录的下载文件");
    if (raw == "recorded_original") return conflict_decision_tr(L"recorded original", L"已记录的原件");
    if (raw == "absent") return conflict_decision_tr(L"absent", L"不存在");
    if (raw == "present") return conflict_decision_tr(L"present", L"存在");
    if (raw == "modified") return conflict_decision_tr(L"modified", L"已修改");
    if (raw == "missing") return conflict_decision_tr(L"missing", L"缺失");
    if (raw == "unexpected") return conflict_decision_tr(L"unexpected", L"异常状态");
    if (raw == "unreadable") return conflict_decision_tr(L"unreadable", L"无法读取");
    return widen_text(std::string(raw));
}

std::wstring conflict_decision_localize_wps_provenance(std::string_view raw) const {
    if (raw == "prior_confirmed_archive") return conflict_decision_tr(L"prior confirmed archive", L"先前已确认归档");
    if (raw == "current_archive") return conflict_decision_tr(L"current archive", L"当前归档");
    if (raw == "verified_upload_history") return conflict_decision_tr(L"verified upload history", L"已核验上传历史");
    if (raw == "none" || raw == "absent") return conflict_decision_tr(L"none", L"无");
    if (raw == "unverified") return conflict_decision_tr(L"unverified", L"未核验");
    if (raw == "unknown") return conflict_decision_tr(L"unknown", L"未知");
    return widen_text(std::string(raw));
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
        conflict_decision_localize_wps_status(res.raw_status) +
        conflict_decision_tr(L" | Detail: ", L" | 说明：") +
        conflict_decision_localize_diag_code(widen_text(res.diagnostic_code)));

    if (res.outcome == WpsInspectOutcome::pending_settle_eligible ||
        res.outcome == WpsInspectOutcome::pending_retained_not_settleable) {
        rows.push_back(
            conflict_decision_tr(L"Target path: ", L"目标相对路径：") + widen_text(res.relative_path));
        rows.push_back(
            conflict_decision_tr(L"Phase / Epoch: ", L"阶段 / 代际：") +
            conflict_decision_localize_wps_phase(res.phase) + L" / " + std::to_wstring(res.epoch) +
            conflict_decision_tr(L" | Published candidate: ", L" | 已发布候选：") +
            (res.already_published_candidate ? conflict_decision_tr(L"yes", L"是") : conflict_decision_tr(L"no", L"否")) +
            conflict_decision_tr(L" | Baseline current: ", L" | 基线一致：") +
            (res.baseline_current ? conflict_decision_tr(L"yes", L"是") : conflict_decision_tr(L"no", L"否")));
        rows.push_back(
            conflict_decision_tr(L"Operation: ", L"操作编号：") + widen_text(res.operation));
        rows.push_back(
            conflict_decision_tr(L"Active file: ", L"当前文件：") +
            conflict_decision_localize_wps_slot_status(res.active.status) + L" — " + widen_text(res.active.path));
        rows.push_back(
            conflict_decision_tr(L"Download stage: ", L"下载暂存：") +
            conflict_decision_localize_wps_slot_status(res.download_stage.status) + L" — " + widen_text(res.download_stage.path));
        rows.push_back(
            conflict_decision_tr(L"Original quarantine: ", L"原件隔离区：") +
            conflict_decision_localize_wps_slot_status(res.original_quarantine.status) + L" — " + widen_text(res.original_quarantine.path));
        rows.push_back(
            conflict_decision_tr(L"Upload history provenance: ", L"上传历史溯源：") +
            conflict_decision_localize_wps_provenance(res.upload_history_provenance));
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
        rows.push_back(conflict_decision_tr(L"CLI detail: ", L"执行详情：") +
                       conflict_decision_localize_diag_code(extraDiag));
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
        (res.raw_status.empty() ? conflict_decision_tr(L"(unconfirmed)", L"（未确认）") : conflict_decision_localize_wps_status(res.raw_status)) +
        conflict_decision_tr(L" | Detail: ", L" | 说明：") +
        conflict_decision_localize_diag_code(widen_text(res.diagnostic_code)));
    if (res.outcome == WpsSettleOutcome::settled_existing_publication) {
        rows.push_back(
            conflict_decision_tr(L"Operation: ", L"操作编号：") + widen_text(res.operation) +
            conflict_decision_tr(L" | Epoch: ", L" | 代际：") + std::to_wstring(res.epoch));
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
        rows.push_back(conflict_decision_tr(L"CLI detail: ", L"执行详情：") +
                       conflict_decision_localize_diag_code(extraDiag));
    }
    conflict_decision_populate_result_rows(rows);
}

void conflict_decision_layout_action_grid(
    Grid const& grid,
    std::vector<Button> const& candidates,
    double availableWidth) {
    if (!grid) return;
    std::vector<Button> visible;
    visible.reserve(candidates.size());
    for (auto const& btn : candidates) {
        if (btn && btn.Visibility() == Visibility::Visible) visible.push_back(btn);
    }
    if (visible.empty()) {
        grid.Visibility(Visibility::Collapsed);
        return;
    }
    grid.Visibility(Visibility::Visible);
    unsigned cols = 1;
    if (availableWidth >= 300.0) cols = 2;
    if (availableWidth >= 520.0) cols = 3;
    cols = (std::min)(cols, static_cast<unsigned>(visible.size()));
    const unsigned rows = static_cast<unsigned>((visible.size() + cols - 1) / cols);
    if (grid.ColumnDefinitions().Size() != cols || grid.RowDefinitions().Size() != rows) {
        grid.ColumnDefinitions().Clear();
        grid.RowDefinitions().Clear();
        for (unsigned c = 0; c < cols; ++c) col_def(grid, GridUnitType::Auto);
        for (unsigned r = 0; r < rows; ++r) row_def(grid, GridUnitType::Auto);
    }
    for (unsigned i = 0; i < visible.size(); ++i) {
        visible[i].HorizontalAlignment(HorizontalAlignment::Left);
        visible[i].MaxWidth((std::max)(180.0, availableWidth - 8.0));
        Grid::SetRow(visible[i], i / cols);
        Grid::SetColumn(visible[i], i % cols);
    }
}

void conflict_decision_layout_action_grids() {
    if (!conflictDecisionCard) return;
    const double avail = conflictDecisionCard.ActualWidth() > 100.0
        ? conflictDecisionCard.ActualWidth() - 48.0
        : 540.0;
    conflict_decision_layout_action_grid(
        conflictDecisionPrimaryRow,
        {conflictDecisionWpsClearPendingBtn,
         conflictDecisionWpsSettleBtn,
         conflictDecisionWpsInspectBtn,
         conflictDecisionKeepLocalBtn,
         conflictDecisionKeepCloudBtn,
         conflictDecisionDisconnectBtn,
         conflictDecisionOpenFolderBtn},
        avail);
    conflict_decision_layout_action_grid(
        conflictDecisionInspectRow,
        {conflictDecisionOpenOriginalBtn,
         conflictDecisionOpenConflictCopyBtn,
         conflictDecisionOpenWorkArchiveBtn,
         conflictDecisionCopyOutBtn},
        avail);
    conflict_decision_layout_action_grid(
        conflictDecisionSecondaryRow,
        {conflictDecisionHistoryBtn,
         conflictDecisionRecheckBtn,
         conflictDecisionOnlineRecycleBtn,
         conflictDecisionActivityBtn,
         conflictDecisionSettingsBtn,
         conflictDecisionCopyResultBtn},
        avail);
}

void conflict_decision_apply_button_visibility_and_state() {
    if (!conflictDecisionCard) return;
    const auto& r = conflictDecisionRoute;
    const bool scanningCloud = conflictDecisionCloudScanInFlight;
    const bool anyBusy = conflictDecisionBusy || scanningCloud;
    const bool idle = !conflictDecisionBusy;
    const bool cloudIdle = !anyBusy;

    // Live worker offers have one decision surface. Never show the offline
    // replacement inspector for a pending upload or an active file review.
    const bool liveUpload=child&&current_wps_diagnostic_child()&&
        (currentSyncIssue==sync_recovery::Issue::Upload||currentSyncIssue==sync_recovery::Issue::UploadMetadata);
    const bool liveReview=child&&(can_review_files()||can_decide_missing());
    conflictDecisionCard.Visibility(r.panel_visible&&!liveUpload&&!liveReview ? Visibility::Visible : Visibility::Collapsed);
    refresh_sync_page_now_accent();
    if (conflictDecisionProgress) {
        conflictDecisionProgress.IsActive(anyBusy);
        conflictDecisionProgress.Visibility(anyBusy ? Visibility::Visible : Visibility::Collapsed);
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

    auto setBtn = [](Button const& btn, bool visible, bool enabled) {
        if (!btn) return;
        btn.Visibility(visible ? Visibility::Visible : Visibility::Collapsed);
        btn.IsEnabled(enabled);
    };
    auto setAccent = [](Button const& btn, bool accent) {
        if (!btn) return;
        if (accent) {
            apply_accent_button(btn);
        } else {
            btn.ClearValue(FrameworkElement::StyleProperty());
        }
    };

    const bool isConflict = (r.situation == conflict_pending_decision_route::SituationKind::ordinary_conflict);
    const bool isWpsReconcile =
        (r.situation == conflict_pending_decision_route::SituationKind::wps_reconcile_pending);
    const bool wpsUploadOnly = isWpsReconcile &&
        conflictDecisionWpsPendingChecked && conflictDecisionWpsPendingReadable &&
        !conflictDecisionWpsPendingHasLocalReplace && conflictDecisionWpsPendingHasClearable;
    const bool showWpsLocalReplace = isWpsReconcile && !wpsUploadOnly;
    const bool isCloudDecision =
        r.situation == conflict_pending_decision_route::SituationKind::google_drive_conflict_pending ||
        r.situation == conflict_pending_decision_route::SituationKind::onedrive_conflict_pending;
    const bool isHold =
        r.situation == conflict_pending_decision_route::SituationKind::direct_s3_hold ||
        r.situation == conflict_pending_decision_route::SituationKind::direct_webdav_move_hold ||
        r.situation == conflict_pending_decision_route::SituationKind::direct_sftp_identity_hold;

    if (conflictDecisionInfoBar && wpsUploadOnly) {
        conflictDecisionInfoBar.Title(hstring(conflict_decision_tr(
            L"WPS unconfirmed records need review",
            L"WPS 未确认记录需要核对")));
        conflictDecisionInfoBar.Message(hstring(conflict_decision_tr(
            L"Detected unconfirmed upload or rename records. Local files, cloud files and confirmed baselines are preserved; clearing these records resumes synchronization automatically.",
            L"检测到未确认的上传或重命名记录。本地文件、云端文件与已确认基线均已保留；确认清理后将自动恢复同步。")));
        conflictDecisionInfoBar.Severity(InfoBarSeverity::Warning);
    }

    setBtn(conflictDecisionOpenFolderBtn, r.allow_open_local_folder, idle && r.allow_open_local_folder);
    setBtn(conflictDecisionHistoryBtn, isConflict, idle && r.allow_view_restore_history);
    setBtn(conflictDecisionRecheckBtn, isConflict || isCloudDecision, (isCloudDecision ? cloudIdle : idle) && r.allow_readonly_recheck);
    setBtn(conflictDecisionWpsInspectBtn, showWpsLocalReplace, idle && r.allow_wps_inspect);
    setBtn(conflictDecisionWpsClearPendingBtn, isWpsReconcile && conflictDecisionWpsPendingHasClearable, idle && conflictDecisionWpsPendingHasClearable);
    setBtn(conflictDecisionWpsSettleBtn, showWpsLocalReplace && r.allow_wps_explicit_settle, idle && r.allow_wps_explicit_settle);
    setBtn(conflictDecisionDisconnectBtn, r.allow_disconnect_normal && !wpsUploadOnly, idle && r.allow_disconnect_normal && !wpsUploadOnly);
    setBtn(conflictDecisionActivityBtn, isHold || isWpsReconcile || isConflict || isCloudDecision, idle && r.allow_open_activity_details);
    setBtn(conflictDecisionSettingsBtn, r.allow_open_connection_settings, idle && r.allow_open_connection_settings);

    // Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) direct Explorer & safe resolution buttons.
    setBtn(conflictDecisionOpenOriginalBtn, isCloudDecision, cloudIdle && r.allow_open_original_file);
    setBtn(conflictDecisionOpenConflictCopyBtn, isCloudDecision, cloudIdle && r.allow_open_conflict_copy);
    setBtn(conflictDecisionOpenWorkArchiveBtn, isCloudDecision, cloudIdle && r.allow_open_work_archive_folder);
    setBtn(conflictDecisionKeepLocalBtn, isCloudDecision, cloudIdle && r.allow_safe_keep_local);
    setBtn(conflictDecisionKeepCloudBtn, isCloudDecision, cloudIdle && r.allow_safe_keep_cloud);
    setBtn(conflictDecisionCopyOutBtn, isCloudDecision, cloudIdle && r.allow_copy_out_to_inspect);
    setBtn(conflictDecisionOnlineRecycleBtn, isCloudDecision && r.allow_open_online_recycle_bin, idle && r.allow_open_online_recycle_bin);

    // Single Accent button invariant across all visible situations.
    setAccent(conflictDecisionKeepLocalBtn, isCloudDecision);
    setAccent(conflictDecisionWpsClearPendingBtn, wpsUploadOnly);
    setAccent(conflictDecisionWpsSettleBtn, showWpsLocalReplace && r.allow_wps_explicit_settle);
    setAccent(conflictDecisionWpsInspectBtn, showWpsLocalReplace && r.allow_wps_inspect && !r.allow_wps_explicit_settle);
    setAccent(conflictDecisionDisconnectBtn, showWpsLocalReplace && !r.allow_wps_inspect && !r.allow_wps_explicit_settle && r.requires_stop_before_wps_inspect && r.allow_disconnect_normal);
    setAccent(conflictDecisionOpenFolderBtn, !isCloudDecision && !isWpsReconcile && r.allow_open_local_folder);

    if (conflictDecisionOnlineRecycleBtn && isCloudDecision) {
        const auto label = (r.cloud_provider == conflict_pending_decision_route::CloudProviderKind::onedrive)
            ? conflict_decision_tr(L"Open OneDrive Recycle Bin online", L"在线打开 OneDrive 回收站")
            : conflict_decision_tr(L"Open Google Drive Trash online", L"在线打开 Google Drive 回收站");
        conflictDecisionOnlineRecycleBtn.Content(box_value(hstring(label)));
    }
    if (conflictDecisionProviderNoteText) {
        if (isCloudDecision && r.deletion_propagation_off_notice) {
            conflictDecisionProviderNoteText.Text(hstring(conflict_decision_pick(
                conflict_pending_decision_route::provider_deletion_off_notice(r.cloud_provider))));
            conflictDecisionProviderNoteText.Visibility(Visibility::Visible);
        } else {
            conflictDecisionProviderNoteText.Text(L"");
            conflictDecisionProviderNoteText.Visibility(Visibility::Collapsed);
        }
    }

    if (conflictDecisionCopyResultBtn) {
        const bool hasSummary = !conflictDecisionCopyableSummary.empty();
        conflictDecisionCopyResultBtn.Visibility(hasSummary ? Visibility::Visible : Visibility::Collapsed);
        conflictDecisionCopyResultBtn.IsEnabled(idle && hasSummary);
    }

    conflict_decision_layout_action_grids();

    if (conflictDecisionStatusText) {
        std::wstring statusMsg;
        if (conflictDecisionBusy) {
            statusMsg = conflict_decision_tr(
                L"Running isolated read-only check / decision command…",
                L"正在后台执行隔离检查或显式决策命令…");
        } else if (scanningCloud) {
            statusMsg = conflict_decision_tr(
                L"Scanning local conflict copies and .cloudsync-work recovery archives…",
                L"正在后台扫描本地冲突副本与 .cloudsync-work 恢复归档…");
        } else if (isCloudDecision) {
            std::size_t conflictCount = 0;
            std::size_t archiveCount = 0;
            for (auto const& item : conflictDecisionCloudItems) {
                if (item.artifact.is_conflict_copy()) ++conflictCount;
                if (item.artifact.is_work_archive()) ++archiveCount;
            }
            if (!conflictDecisionLastCloudActionNotice.empty()) {
                statusMsg = conflictDecisionLastCloudActionNotice;
            } else if (r.requires_stop_before_local_resolution) {
                statusMsg = conflict_decision_tr(
                    L"Workspace is running. You can open files, inspect .cloudsync-work archives, or copy out to inspect now. Disconnect first before running Keep local / Keep cloud so sync cannot race with local replacement.",
                    L"当前工作区正在运行。您现在可以直接打开文件、浏览 .cloudsync-work 归档或复制出独立副本核对；如需执行「保留本地副本」或「保留云端副本」，请先点击「断开同步」避免与同步进程竞争。");
            } else if (conflictCount > 0 || archiveCount > 0) {
                statusMsg = conflict_decision_tr(
                    L"Detected " + std::to_wstring(conflictCount) + L" conflict copy item(s) and " +
                        std::to_wstring(archiveCount) + L" .cloudsync-work recovery archive(s). Select an item below to inspect or resolve safely (replaced files are archived to .cloudsync-work, never silently deleted).",
                    L"已识别 " + std::to_wstring(conflictCount) + L" 个冲突副本与 " +
                        std::to_wstring(archiveCount) + L" 个 .cloudsync-work 本地恢复归档。请在下方选择条目核对或安全决策（被替换文件会先归档到 .cloudsync-work，绝不静默删除）。");
            } else {
                statusMsg = conflict_decision_tr(
                    L"Conflict or pending sync issue reported. No conflict copy file was found locally yet — open the local folder or Activity details to review, or run Read-only recheck.",
                    L"检测到冲突或待处理同步状态，本地暂未扫描到冲突副本文件。请打开本地同步目录或查看活动详情核对，或点击「只读重新核查」。");
            }
            if (conflictDecisionCloudScanTruncated) {
                statusMsg += conflict_decision_tr(
                    L" (Showing first bounded batch; open the folder to inspect additional files.)",
                    L"（仅展示有界扫描的首批条目，更多文件请直接打开目录查看。）");
            }
        } else if (wpsUploadOnly) {
            statusMsg = conflict_decision_tr(
                L"After you click \"Review & clear records…\" and confirm, CloudSync automatically disconnects, clears the stuck records, and restarts synchronization.",
                L"点击「核对并清理记录…」并在确认后，CloudSync 会自动断开当前会话、清理卡住的记录并重新开始同步。");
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
    refresh_sync_page_now_accent();
}

void conflict_decision_sync_from_app(bool forceCloudRescan = false) {
    // The current worker is awaiting a decision before it creates any copies.
    // Historical recovery tools stay available for independent pending work.
    if (panelStatusState == state_conflict && !conflictDecisionBusy &&
        (can_review_files() || can_decide_missing())) {
        if (conflictDecisionCard) conflictDecisionCard.Visibility(Visibility::Collapsed);
        refresh_sync_page_now_accent();
        return;
    }
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    const int currentMode = child ? connectedWorkspaceMode : mode();
    conflict_decision_refresh_cloud_items_if_needed(resolvedRoot, currentMode, forceCloudRescan);

    auto facts = conflict_decision_collect_facts();
    conflictDecisionRoute = conflict_pending_decision_route::classify(facts);

    if (conflictDecisionRoute.situation ==
            conflict_pending_decision_route::SituationKind::wps_reconcile_pending &&
        (!conflictDecisionWpsPendingChecked ||
         conflictDecisionWpsPendingRoot != resolvedRoot ||
         conflictDecisionWpsPendingState != resolvedState)) {
        conflict_decision_refresh_wps_pending_async();
    }

    const bool isCloudDecision =
        conflictDecisionRoute.situation ==
            conflict_pending_decision_route::SituationKind::google_drive_conflict_pending ||
        conflictDecisionRoute.situation ==
            conflict_pending_decision_route::SituationKind::onedrive_conflict_pending;

    if (isCloudDecision && !conflictDecisionBusy) {
        if (!conflictDecisionCloudItems.empty()) {
            conflict_decision_render_cloud_item_rows();
        } else if (conflictDecisionResultList) {
            conflictDecisionUpdatingList = true;
            conflictDecisionResultList.Items().Clear();
            conflictDecisionResultList.Visibility(Visibility::Collapsed);
            conflictDecisionUpdatingList = false;
            conflictDecisionCopyableSummary.clear();
        }
    } else if (!conflictDecisionRoute.panel_visible && !conflictDecisionBusy) {
        conflictDecisionCopyableSummary.clear();
        if (conflictDecisionResultList) {
            conflictDecisionUpdatingList = true;
            conflictDecisionResultList.Items().Clear();
            conflictDecisionResultList.Visibility(Visibility::Collapsed);
            conflictDecisionUpdatingList = false;
        }
    }
    conflict_decision_apply_button_visibility_and_state();
}

void conflict_decision_run_ordinary_readonly_recheck() {
    if (conflictDecisionBusy || quitting) return;
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    const int currentMode = child ? connectedWorkspaceMode : mode();
    if (conflict_pending_decision_route::is_cloud_drive_mode(currentMode)) {
        conflictDecisionLastCloudActionNotice = conflict_decision_tr(
            L"Running read-only rescan of local conflict copies and .cloudsync-work archives…",
            L"正在后台执行只读重新扫描（冲突副本与 .cloudsync-work 归档）…");
        conflict_decision_apply_button_visibility_and_state();
        conflict_decision_refresh_cloud_items_if_needed(
            resolvedRoot, currentMode, /*forceScan=*/true, /*announceRecheck=*/true);
        return;
    }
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

void conflict_decision_reveal_path_in_explorer(fs::path const& rootDir, fs::path const& targetPath) {
    auto argsOpt = conflict_pending_decision_route::build_explorer_select_args(
        rootDir.wstring(),
        targetPath.wstring());
    if (!argsOpt ||
        !conflict_decision_all_ancestors_ordinary(rootDir, targetPath) ||
        !conflict_decision_is_ordinary_non_reparse(targetPath, false)) {
        settings_message(
            conflict_decision_tr(
                L"Refused to open path: target is missing, outside the workspace root, or a symbolic link / reparse point.",
                L"已拒绝打开路径：目标文件不存在、超出工作区根目录，或为符号链接/重解析点。"),
            2);
        return;
    }
    if (reinterpret_cast<INT_PTR>(ShellExecuteW(
            nullptr, L"open", L"explorer.exe", argsOpt->c_str(), nullptr, SW_SHOWNORMAL)) <= 32) {
        settings_message(
            conflict_decision_tr(
                L"Could not reveal the file in File Explorer.",
                L"无法在资源管理器中定位该文件。"),
            2);
    }
}

void conflict_decision_open_work_archive_in_explorer() {
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    if (resolvedRoot.empty()) return;
    fs::path targetFolder = resolvedRoot / fs::path(conflict_pending_decision_route::work_dir_name);
    if (auto const* sel = conflict_decision_selected_cloud_item();
        sel && sel->artifact.is_work_archive() && sel->fullArtifactPath.has_parent_path()) {
        fs::path parentFolder = sel->fullArtifactPath.parent_path();
        if (conflict_decision_all_ancestors_ordinary(resolvedRoot, parentFolder) &&
            conflict_decision_is_ordinary_non_reparse(parentFolder, true)) {
            targetFolder = parentFolder;
        }
    }
    if (!conflict_decision_all_ancestors_ordinary(resolvedRoot, targetFolder) ||
        !conflict_decision_is_ordinary_non_reparse(targetFolder, true)) {
        settings_message(
            conflict_decision_tr(
                L".cloudsync-work archive folder is unavailable or not an ordinary directory.",
                L".cloudsync-work 归档目录不存在或不是普通本地文件夹。"),
            2);
        return;
    }
    if (reinterpret_cast<INT_PTR>(ShellExecuteW(
            nullptr, L"open", targetFolder.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32) {
        settings_message(
            conflict_decision_tr(
                L"Could not open the .cloudsync-work archive folder in File Explorer.",
                L"无法在资源管理器中打开 .cloudsync-work 归档目录。"),
            2);
    }
}

void conflict_decision_open_online_recycle_in_browser() {
    const auto url =
        conflict_pending_decision_route::provider_online_recycle_url(conflictDecisionRoute.cloud_provider);
    if (url.empty() || !url.starts_with(L"https://")) return;
    std::wstring urlCopy(url);
    if (reinterpret_cast<INT_PTR>(ShellExecuteW(
            nullptr, L"open", urlCopy.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32) {
        settings_message(
            conflict_decision_tr(
                L"Could not open the provider online recycle bin / trash URL in your browser.",
                L"无法在浏览器中打开云端回收站页面。"),
            2);
    }
}

std::wstring conflict_decision_next_archive_batch_id() {
    ++conflictDecisionBatchCounter;
    wchar_t buf[64]{};
    swprintf_s(
        buf,
        L"%016llx-%04lx-%04x",
        static_cast<unsigned long long>(GetTickCount64()),
        static_cast<unsigned long>(GetCurrentProcessId() & 0xFFFFul),
        static_cast<unsigned int>(conflictDecisionBatchCounter & 0xFFFFu));
    return buf;
}

static bool conflict_decision_ensure_dirs_non_reparse(
    fs::path const& anchorDir,
    fs::path const& targetFile,
    std::wstring& errOut) {
    if (!conflict_decision_is_ordinary_non_reparse(anchorDir, true)) {
        errOut = L"anchor-dir-invalid";
        return false;
    }
    fs::path relParent = targetFile.parent_path().lexically_relative(anchorDir);
    if (relParent.empty() || relParent == L".") return true;
    fs::path cur = anchorDir;
    for (auto const& part : relParent) {
        cur /= part;
        const DWORD attrs = GetFileAttributesW(cur.c_str());
        if (attrs == INVALID_FILE_ATTRIBUTES) {
            if (!CreateDirectoryW(cur.c_str(), nullptr)) {
                const DWORD createErr = GetLastError();
                if (createErr != ERROR_ALREADY_EXISTS) {
                    errOut = L"mkdir-failed-" + std::to_wstring(createErr);
                    return false;
                }
            }
        }
        if (!conflict_decision_is_ordinary_non_reparse(cur, true)) {
            errOut = L"dir-reparse-or-non-dir";
            return false;
        }
    }
    return true;
}

static bool conflict_decision_execute_safe_plan(
    conflict_pending_decision_route::SafeLocalResolutionPlan const& plan,
    fs::path const& rootDir,
    std::wstring& errOut) {
    using namespace conflict_pending_decision_route;
    if (!plan.valid) {
        errOut = L"invalid-plan";
        return false;
    }
    if (!conflict_decision_is_ordinary_non_reparse(rootDir, true)) {
        errOut = L"root-unavailable";
        return false;
    }

    if (plan.action == LocalResolutionKind::copy_out_to_inspect) {
        const fs::path src(plan.primary_source_path);
        const fs::path dst(plan.primary_target_path);
        const fs::path dstDir = dst.parent_path();
        if (!conflict_decision_all_ancestors_ordinary(rootDir, src) ||
            !conflict_decision_is_ordinary_non_reparse(src, false)) {
            errOut = L"source-invalid-or-reparse";
            return false;
        }
        if (GetFileAttributesW(dstDir.c_str()) == INVALID_FILE_ATTRIBUTES) {
            std::error_code ec;
            fs::create_directories(dstDir, ec);
            if (ec) {
                errOut = L"inspect-dir-create-failed";
                return false;
            }
        }
        if (!conflict_decision_is_ordinary_non_reparse(dstDir, true)) {
            errOut = L"inspect-dir-reparse";
            return false;
        }
        if (GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES) {
            errOut = L"inspect-target-already-exists";
            return false;
        }
        if (!CopyFileW(src.c_str(), dst.c_str(), TRUE)) {
            errOut = L"copy-out-failed-" + std::to_wstring(GetLastError());
            return false;
        }
        return true;
    }

    if (plan.action == LocalResolutionKind::keep_cloud_copy) {
        const fs::path src(plan.archive_source_path);
        const fs::path dst(plan.archive_target_path);
        if (!conflict_decision_all_ancestors_ordinary(rootDir, src) ||
            !conflict_decision_is_ordinary_non_reparse(src, false)) {
            errOut = L"conflict-copy-invalid-or-reparse";
            return false;
        }
        if (!conflict_decision_ensure_dirs_non_reparse(rootDir, dst, errOut)) {
            return false;
        }
        if (GetFileAttributesW(dst.c_str()) != INVALID_FILE_ATTRIBUTES) {
            errOut = L"archive-target-exists";
            return false;
        }
        if (!MoveFileExW(src.c_str(), dst.c_str(), 0)) {
            errOut = L"archive-move-failed-" + std::to_wstring(GetLastError());
            return false;
        }
        return true;
    }

    // LocalResolutionKind::keep_local_copy:
    // Step 1: Archive replaced original into .cloudsync-work first (never delete!).
    // Step 2: Move conflict copy (or copy .cloudsync-work archive) into original path.
    // On Step 2 failure, roll back Step 1 so zero data is ever lost.
    const fs::path primarySrc(plan.primary_source_path);
    const fs::path primaryDst(plan.primary_target_path);
    if (!conflict_decision_all_ancestors_ordinary(rootDir, primarySrc) ||
        !conflict_decision_is_ordinary_non_reparse(primarySrc, false)) {
        errOut = L"local-copy-invalid-or-reparse";
        return false;
    }

    bool archivedOriginal = false;
    fs::path archSrc;
    fs::path archDst;
    if (!plan.archive_source_path.empty()) {
        archSrc = fs::path(plan.archive_source_path);
        archDst = fs::path(plan.archive_target_path);
        if (!conflict_decision_all_ancestors_ordinary(rootDir, archSrc) ||
            !conflict_decision_is_ordinary_non_reparse(archSrc, false)) {
            errOut = L"original-invalid-or-reparse";
            return false;
        }
        if (!conflict_decision_ensure_dirs_non_reparse(rootDir, archDst, errOut)) {
            return false;
        }
        if (GetFileAttributesW(archDst.c_str()) != INVALID_FILE_ATTRIBUTES) {
            errOut = L"archive-target-exists";
            return false;
        }
        if (!MoveFileExW(archSrc.c_str(), archDst.c_str(), 0)) {
            errOut = L"archive-original-failed-" + std::to_wstring(GetLastError());
            return false;
        }
        archivedOriginal = true;
    }

    if (!conflict_decision_ensure_dirs_non_reparse(rootDir, primaryDst, errOut)) {
        if (archivedOriginal) {
            MoveFileExW(archDst.c_str(), archSrc.c_str(), 0);
        }
        return false;
    }
    if (GetFileAttributesW(primaryDst.c_str()) != INVALID_FILE_ATTRIBUTES) {
        if (archivedOriginal) {
            MoveFileExW(archDst.c_str(), archSrc.c_str(), 0);
        }
        errOut = L"original-target-occupied";
        return false;
    }

    BOOL step2Ok = FALSE;
    if (plan.copy_primary_instead_of_move) {
        step2Ok = CopyFileW(primarySrc.c_str(), primaryDst.c_str(), TRUE);
    } else {
        step2Ok = MoveFileExW(primarySrc.c_str(), primaryDst.c_str(), 0);
    }
    if (!step2Ok) {
        const DWORD step2Err = GetLastError();
        if (archivedOriginal) {
            const BOOL rbOk = MoveFileExW(archDst.c_str(), archSrc.c_str(), 0);
            errOut = rbOk
                ? (L"promote-failed-rolled-back-" + std::to_wstring(step2Err))
                : (L"promote-failed-original-archived-" + std::to_wstring(step2Err));
        } else {
            errOut = L"promote-failed-" + std::to_wstring(step2Err);
        }
        return false;
    }
    return true;
}

static fs::path conflict_decision_default_inspect_dir(fs::path const& rootDir) {
    if (rootDir.has_parent_path()) {
        fs::path parent = rootDir.parent_path();
        if (!parent.empty() && parent != rootDir) {
            fs::path cand = parent / L"CloudSync-Conflict-Inspect";
            if (!conflict_pending_decision_route::is_path_strictly_inside_root(
                    rootDir.wstring(), cand.wstring())) {
                return cand;
            }
        }
    }
    wchar_t tempBuf[MAX_PATH + 2]{};
    const DWORD len = GetTempPathW(MAX_PATH, tempBuf);
    if (len > 0 && len < MAX_PATH) {
        return fs::path(tempBuf) / L"CloudSync-Conflict-Inspect";
    }
    return fs::path(L"C:\\CloudSync-Conflict-Inspect");
}

winrt::fire_and_forget conflict_decision_confirm_and_run_cloud_resolution_async(
    conflict_pending_decision_route::LocalResolutionKind action) {
    using namespace conflict_pending_decision_route;
    if (conflictDecisionBusy || modalDialogOpen || quitting || rebuilding) co_return;
    if (action != LocalResolutionKind::copy_out_to_inspect && child != nullptr) {
        conflict_decision_sync_from_app();
        co_return;
    }
    auto const* selectedPtr = conflict_decision_selected_cloud_item();
    if (!selectedPtr) {
        conflict_decision_sync_from_app();
        co_return;
    }
    const ConflictDecisionCloudItem selected = *selectedPtr;
    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    if (resolvedRoot.empty()) co_return;

    const std::wstring batchId = conflict_decision_next_archive_batch_id();
    fs::path inspectDir = conflict_decision_default_inspect_dir(resolvedRoot);
    std::wstring inspectLeaf = selected.fullArtifactPath.filename().wstring();
    if (inspectLeaf.size() > 160) {
        inspectLeaf = inspectLeaf.substr(0, 160);
    }
    while (!inspectLeaf.empty() && (inspectLeaf.back() == L' ' || inspectLeaf.back() == L'.')) {
        inspectLeaf.pop_back();
    }
    if (inspectLeaf.empty()) {
        inspectLeaf = L"inspect-copy";
    }
    inspectLeaf = batchId.substr(0, 8) + L"-" + inspectLeaf;

    auto owner = settings;
    if (!owner || !owner.Content()) co_return;
    auto contentRoot = owner.Content().try_as<FrameworkElement>();
    if (!contentRoot || !contentRoot.XamlRoot()) co_return;

    SafeLocalResolutionPlan plan{};
    if (action != LocalResolutionKind::copy_out_to_inspect) {
        plan = plan_cloud_local_resolution(
            action,
            resolvedRoot.wstring(),
            selected.relArtifactPath,
            selected.resolvedOriginalRelPath,
            selected.originalExists,
            selected.artifact.is_work_archive(),
            batchId);
        if (!plan.valid) {
            const std::wstring reason = conflict_decision_localize_diag_code(widen_text(plan.diagnostic_code));
            settings_message(
                conflict_decision_tr(
                    L"Cannot run this local resolution safely (" + reason + L").",
                    L"无法安全执行此本地决策（" + reason + L"）。"),
                2);
            co_return;
        }
    }

    auto weak = get_weak();
    ContentDialogResult choice = ContentDialogResult::None;
    TextBox inspectDirBox{nullptr};
    auto copyOutValidatedPlan = std::make_shared<SafeLocalResolutionPlan>();
    {
        ModalDialogGuard modal{modalDialogOpen};
        if (!modal) co_return;

        ContentDialog dialog;
        dialog.XamlRoot(contentRoot.XamlRoot());
        dialog.RequestedTheme(contentRoot.ActualTheme());
        dialog.CloseButtonText(ui::htr(L"Cancel"));
        dialog.DefaultButton(ContentDialogButton::Close);

        StackPanel body;
        body.Spacing(8);

        InfoBar copyOutErrorBar{nullptr};
        auto addLine = [&](std::wstring const& line) {
            auto t = raw_text(hstring(line), 12);
            t.TextWrapping(TextWrapping::Wrap);
            t.IsTextSelectionEnabled(true);
            body.Children().Append(t);
        };

        if (action == LocalResolutionKind::keep_local_copy) {
            dialog.Title(box_value(hstring(conflict_decision_tr(
                L"Confirm: Keep local copy (archive replaced file)",
                L"确认：保留本地副本（原文件将先归档）"))));
            dialog.PrimaryButtonText(hstring(conflict_decision_tr(
                L"Keep local copy", L"确认保留本地副本")));
            addLine(conflict_decision_tr(
                L"This action promotes the selected local conflict/archived copy to the original workspace path. The replaced file is NEVER deleted — it is archived first into .cloudsync-work.",
                L"此操作会将选中的本地冲突副本/归档副本恢复到原路径。被替换的文件绝不会被删除，而是先完整归档到 .cloudsync-work 目录。"));
            addLine(conflict_decision_tr(L"Source (kept): ", L"保留来源：") + plan.primary_source_path);
            addLine(conflict_decision_tr(L"Target path: ", L"恢复目标：") + plan.primary_target_path);
            if (!plan.archive_target_path.empty()) {
                addLine(conflict_decision_tr(L"Replaced file archived to: ", L"被替换文件归档至：") +
                        plan.archive_target_path);
            }
        } else if (action == LocalResolutionKind::keep_cloud_copy) {
            dialog.Title(box_value(hstring(conflict_decision_tr(
                L"Confirm: Keep cloud copy (archive conflict copy)",
                L"确认：保留云端副本（冲突副本将归档）"))));
            dialog.PrimaryButtonText(hstring(conflict_decision_tr(
                L"Keep cloud copy", L"确认保留云端副本")));
            addLine(conflict_decision_tr(
                L"This action keeps the cloud file at the original path untouched and safely moves the conflict copy into .cloudsync-work so zero data is lost.",
                L"此操作会保持原路径上的云端文件不变，并将冲突副本安全移入 .cloudsync-work 归档目录，确保零静默数据丢失。"));
            addLine(conflict_decision_tr(L"Original kept untouched: ", L"保持不变的原文件：") +
                    selected.fullOriginalPath.wstring());
            addLine(conflict_decision_tr(L"Conflict copy archived to: ", L"冲突副本归档至：") +
                    plan.archive_target_path);
        } else {
            dialog.Title(box_value(hstring(conflict_decision_tr(
                L"Copy out to inspect (read-only)",
                L"复制副本以便独立核对（只读）"))));
            dialog.PrimaryButtonText(hstring(conflict_decision_tr(
                L"Copy out", L"确认复制")));
            copyOutErrorBar = InfoBar();
            copyOutErrorBar.Severity(InfoBarSeverity::Error);
            copyOutErrorBar.IsClosable(false);
            copyOutErrorBar.IsOpen(false);
            copyOutErrorBar.Visibility(Visibility::Collapsed);
            Automation::AutomationProperties::SetAutomationId(
                copyOutErrorBar, L"ConflictDecisionCopyOutError");
            body.Children().Append(copyOutErrorBar);

            addLine(conflict_decision_tr(
                L"Copies the selected file to a folder OUTSIDE your synchronized workspace so you can open and compare it without modifying the workspace or triggering an upload.",
                L"将选中文件复制到同步工作区之外的独立文件夹，便于安全打开对比，不会修改工作区文件也不会触发同步上传。"));
            addLine(conflict_decision_tr(L"Source file: ", L"源文件：") + selected.fullArtifactPath.wstring());

            Grid dirRow;
            dirRow.ColumnSpacing(8);
            dirRow.HorizontalAlignment(HorizontalAlignment::Stretch);
            {
                ColumnDefinition c0;
                c0.Width({1, GridUnitType::Star});
                ColumnDefinition c1;
                c1.Width({0, GridUnitType::Auto});
                dirRow.ColumnDefinitions().Append(c0);
                dirRow.ColumnDefinitions().Append(c1);
            }
            inspectDirBox = TextBox();
            inspectDirBox.Text(hstring(inspectDir.wstring()));
            inspectDirBox.HorizontalAlignment(HorizontalAlignment::Stretch);
            Automation::AutomationProperties::SetAutomationId(
                inspectDirBox, L"ConflictDecisionCopyOutDirBox");
            inspectDirBox.TextChanged([copyOutErrorBar](auto&&, auto&&) {
                if (copyOutErrorBar) {
                    copyOutErrorBar.IsOpen(false);
                    copyOutErrorBar.Visibility(Visibility::Collapsed);
                }
            });
            Grid::SetColumn(inspectDirBox, 0);
            dirRow.Children().Append(inspectDirBox);

            auto browseBtn = button(hstring(conflict_decision_tr(L"Browse…", L"浏览…")));
            browseBtn.VerticalAlignment(VerticalAlignment::Stretch);
            Grid::SetColumn(browseBtn, 1);
            browseBtn.Click([weak, inspectDirBox](auto&&, auto&&) {
                if (auto self = weak.get(); self && !self->quitting && inspectDirBox) {
                    self->safe([self, inspectDirBox] { self->browse(inspectDirBox, true); });
                }
            });
            dirRow.Children().Append(browseBtn);
            body.Children().Append(dirRow);
            addLine(conflict_decision_tr(L"Output filename: ", L"输出文件名：") + inspectLeaf);

            dialog.PrimaryButtonClick([weak, inspectDirBox, copyOutErrorBar, copyOutValidatedPlan,
                                       resolvedRoot, selected, batchId, inspectDir, inspectLeaf, action](
                                          ContentDialog const&, ContentDialogButtonClickEventArgs const& args) {
                const std::wstring chosenDir = inspectDirBox ? std::wstring(inspectDirBox.Text()) : inspectDir.wstring();
                auto candidate = plan_cloud_local_resolution(
                    action,
                    resolvedRoot.wstring(),
                    selected.relArtifactPath,
                    selected.resolvedOriginalRelPath,
                    selected.originalExists,
                    selected.artifact.is_work_archive(),
                    batchId,
                    chosenDir,
                    inspectLeaf);
                if (!candidate.valid) {
                    if (auto self = weak.get(); self && copyOutErrorBar) {
                        const std::wstring reason = self->conflict_decision_localize_diag_code(
                            widen_text(candidate.diagnostic_code));
                        copyOutErrorBar.Title(hstring(self->conflict_decision_tr(
                            L"Invalid destination folder", L"目标文件夹无效")));
                        copyOutErrorBar.Message(hstring(self->conflict_decision_tr(
                            L"Choose a valid local destination folder outside the sync root (" + reason + L").",
                            L"请选择位于同步根目录之外的有效本地文件夹（" + reason + L"）。")));
                        copyOutErrorBar.IsOpen(true);
                        copyOutErrorBar.Visibility(Visibility::Visible);
                    }
                    args.Cancel(true);
                    return;
                }
                *copyOutValidatedPlan = std::move(candidate);
            });
        }

        auto note = raw_text(hstring(conflict_decision_pick(
            provider_deletion_off_notice(conflictDecisionRoute.cloud_provider))), 12);
        note.TextWrapping(TextWrapping::Wrap);
        note.Foreground(warning_brush(contentRoot.ActualTheme()));
        body.Children().Append(note);

        dialog.Content(dialog_scroll(body, contentRoot, 420.0));
        choice = co_await dialog.ShowAsync();
    }

    auto selfAfterDialog = weak.get();
    if (!selfAfterDialog || selfAfterDialog->quitting || selfAfterDialog->rebuilding) co_return;
    if (choice != ContentDialogResult::Primary) co_return;

    if (action == LocalResolutionKind::copy_out_to_inspect) {
        if (copyOutValidatedPlan && copyOutValidatedPlan->valid) {
            plan = *copyOutValidatedPlan;
        } else {
            const std::wstring chosenDir = inspectDirBox ? std::wstring(inspectDirBox.Text()) : inspectDir.wstring();
            plan = plan_cloud_local_resolution(
                action,
                resolvedRoot.wstring(),
                selected.relArtifactPath,
                selected.resolvedOriginalRelPath,
                selected.originalExists,
                selected.artifact.is_work_archive(),
                batchId,
                chosenDir,
                inspectLeaf);
        }
        if (!plan.valid) {
            const std::wstring reason = selfAfterDialog->conflict_decision_localize_diag_code(
                widen_text(plan.diagnostic_code));
            selfAfterDialog->settings_message(
                selfAfterDialog->conflict_decision_tr(
                    L"Choose a valid local destination folder outside the sync root (" + reason + L").",
                    L"请选择位于同步根目录之外的有效本地文件夹（" + reason + L"）。"),
                2);
            co_return;
        }
    } else if (selfAfterDialog->child != nullptr) {
        selfAfterDialog->conflict_decision_sync_from_app();
        co_return;
    }

    selfAfterDialog->conflictDecisionBusy = true;
    selfAfterDialog->conflict_decision_apply_button_visibility_and_state();

    winrt::apartment_context uiCtx;
    bool execOk = false;
    std::wstring execErr;
    co_await winrt::resume_background();
    try {
        execOk = conflict_decision_execute_safe_plan(plan, resolvedRoot, execErr);
    } catch (...) {
        execOk = false;
        execErr = L"resolution-exception";
    }
    co_await uiCtx;

    auto self = weak.get();
    if (!self || self->quitting || self->rebuilding) co_return;
    self->conflictDecisionBusy = false;

    if (execOk) {
        if (action == LocalResolutionKind::keep_local_copy) {
            self->conflictDecisionLastCloudActionNotice = self->conflict_decision_tr(
                L"Kept local copy at original path. Replaced file was archived safely under .cloudsync-work. Reconnect sync when ready; this does not imply global sync success yet.",
                L"已将本地副本恢复至原路径，被替换文件已安全归档到 .cloudsync-work。确认无误后可重新连接同步；当前操作不代表全局同步已完成。");
        } else if (action == LocalResolutionKind::keep_cloud_copy) {
            self->conflictDecisionLastCloudActionNotice = self->conflict_decision_tr(
                L"Kept cloud copy untouched and archived the conflict copy safely under .cloudsync-work.",
                L"已保持云端原文件不变，并将冲突副本安全归档到 .cloudsync-work 目录。");
        } else {
            self->conflictDecisionLastCloudActionNotice = self->conflict_decision_tr(
                L"Copied file out for independent inspection: ",
                L"已复制出独立核对副本：") + plan.primary_target_path;
            const std::wstring selectArg = L"/select," +
                conflict_pending_decision_route::detail::quote_windows_arg(plan.primary_target_path);
            ShellExecuteW(nullptr, L"open", L"explorer.exe", selectArg.c_str(), nullptr, SW_SHOWNORMAL);
        }
        self->add_log(self->conflictDecisionLastCloudActionNotice);
        self->settings_message(self->conflictDecisionLastCloudActionNotice, 0);
    } else {
        const std::wstring localizedErr = self->conflict_decision_localize_diag_code(execErr);
        const std::wstring failMsg = self->conflict_decision_tr(
            L"Safe local resolution did not complete (no silent data loss): " + localizedErr,
            L"安全本地决策未能完成（未发生静默数据丢失）：" + localizedErr);
        self->conflictDecisionLastCloudActionNotice = failMsg;
        self->add_log(failMsg);
        self->settings_message(failMsg, 2);
    }
    self->conflict_decision_sync_from_app(/*forceCloudRescan=*/true);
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
            widen_text(reviewedSnapshot.operation) +
            conflict_decision_tr(L" (epoch 6 / published)", L"（代际 6 / 已发布）"));
        addDetailLine(
            conflict_decision_tr(L"Active / Quarantine: ", L"当前文件 / 隔离区原件：") +
            conflict_decision_localize_wps_slot_status(reviewedSnapshot.active.status) + L" / " +
            conflict_decision_localize_wps_slot_status(reviewedSnapshot.original_quarantine.status));
        addDetailLine(
            conflict_decision_tr(L"Upload history provenance: ", L"上传历史溯源：") +
            conflict_decision_localize_wps_provenance(reviewedSnapshot.upload_history_provenance));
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
            L"• Original quarantined copy and workspace data files are preserved (no workspace files modified; no remote API call).\n"
            L"• Do NOT delete the index directory.\n"
            L"• Settling this item does NOT mean global synchronization succeeded.\n"
            L"• If settlement fails or its outcome is uncertain, do NOT retry blindly — run read-only inspection again.",
            L"保留与风险说明：\n"
            L"• 隔离区原件与工作区数据文件均原样保留（不修改任何工作区数据文件，也不发起远端请求）。\n"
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

    const auto currentArgs = conflict_pending_decision_route::build_wps_settle_args(
        curRoot.wstring(), curState.wstring(), selfAfterDialog->conflictDecisionLastInspect);
    if (selfAfterDialog->conflictDecisionInspectedRoot != curRoot ||
        selfAfterDialog->conflictDecisionInspectedState != curState ||
        selfAfterDialog->conflictDecisionLastSettle.outcome !=
            conflict_pending_decision_route::WpsSettleOutcome::not_attempted ||
        !currentArgs || *currentArgs != settleArgs) {
        selfAfterDialog->conflict_decision_sync_from_app();
        co_return;
    }
    selfAfterDialog->conflictDecisionLastSettle.outcome =
        conflict_pending_decision_route::WpsSettleOutcome::failed_or_uncertain;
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

    Grid statusRow;
    statusRow.ColumnSpacing(8);
    {
        ColumnDefinition c0;
        c0.Width({0, GridUnitType::Auto});
        ColumnDefinition c1;
        c1.Width({1, GridUnitType::Star});
        statusRow.ColumnDefinitions().Append(c0);
        statusRow.ColumnDefinitions().Append(c1);
    }
    conflictDecisionProgress = ProgressRing();
    conflictDecisionProgress.Width(18);
    conflictDecisionProgress.Height(18);
    conflictDecisionProgress.VerticalAlignment(VerticalAlignment::Top);
    conflictDecisionProgress.IsActive(false);
    conflictDecisionProgress.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionProgress, L"ConflictDecisionProgress");
    Grid::SetColumn(conflictDecisionProgress, 0);
    statusRow.Children().Append(conflictDecisionProgress);

    conflictDecisionStatusText = raw_text(L"", 12);
    conflictDecisionStatusText.TextWrapping(TextWrapping::Wrap);
    conflictDecisionStatusText.IsTextSelectionEnabled(true);
    conflictDecisionStatusText.VerticalAlignment(VerticalAlignment::Center);
    conflictDecisionStatusText.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionStatusText, L"ConflictDecisionStatusText");
    Grid::SetColumn(conflictDecisionStatusText, 1);
    statusRow.Children().Append(conflictDecisionStatusText);
    body.Children().Append(statusRow);

    conflictDecisionProviderNoteText = raw_text(L"", 12);
    conflictDecisionProviderNoteText.TextWrapping(TextWrapping::Wrap);
    conflictDecisionProviderNoteText.IsTextSelectionEnabled(true);
    conflictDecisionProviderNoteText.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionProviderNoteText, L"ConflictDecisionProviderNoteText");
    body.Children().Append(conflictDecisionProviderNoteText);

    // Split actions into responsive multi-row wrapping grids (zero horizontal scrollbars or clipping).
    auto makeActionGrid = []() {
        Grid g;
        g.ColumnSpacing(8);
        g.RowSpacing(8);
        g.HorizontalAlignment(HorizontalAlignment::Stretch);
        return g;
    };

    conflictDecisionPrimaryRow = makeActionGrid();
    conflictDecisionInspectRow = makeActionGrid();
    conflictDecisionSecondaryRow = makeActionGrid();
    auto& primaryActionsRow = conflictDecisionPrimaryRow;
    auto& inspectActionsRow = conflictDecisionInspectRow;
    auto& secondaryActionsRow = conflictDecisionSecondaryRow;

    conflictDecisionOpenFolderBtn = button(hstring(conflict_decision_tr(
        L"Open local sync folder", L"打开本地同步目录")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOpenFolderBtn, L"ConflictDecisionOpenFolderBtn");
    conflictDecisionOpenFolderBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->open_folder(); });
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionOpenFolderBtn);

    conflictDecisionWpsInspectBtn = button(hstring(conflict_decision_tr(
        L"Inspect pending item (read-only)", L"只读检查待处理项")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionWpsInspectBtn, L"ConflictDecisionWpsInspectBtn");
    conflictDecisionWpsInspectBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_run_wps_inspect_async();
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionWpsInspectBtn);

    conflictDecisionWpsClearPendingBtn = button(hstring(conflict_decision_tr(
        L"Review & clear records…", L"核对并清理记录…")));
    conflictDecisionWpsClearPendingBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionWpsClearPendingBtn, L"ConflictDecisionWpsClearPendingBtn");
    conflictDecisionWpsClearPendingBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_clear_wps_pending_async();
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionWpsClearPendingBtn);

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
    primaryActionsRow.Children().Append(conflictDecisionWpsSettleBtn);

    conflictDecisionKeepLocalBtn = button(hstring(conflict_decision_tr(
        L"Keep local copy…", L"保留本地副本…")));
    conflictDecisionKeepLocalBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionKeepLocalBtn, L"ConflictDecisionKeepLocalBtn");
    conflictDecisionKeepLocalBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_confirm_and_run_cloud_resolution_async(
                conflict_pending_decision_route::LocalResolutionKind::keep_local_copy);
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionKeepLocalBtn);

    conflictDecisionKeepCloudBtn = button(hstring(conflict_decision_tr(
        L"Keep cloud copy…", L"保留云端副本…")));
    conflictDecisionKeepCloudBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionKeepCloudBtn, L"ConflictDecisionKeepCloudBtn");
    conflictDecisionKeepCloudBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_confirm_and_run_cloud_resolution_async(
                conflict_pending_decision_route::LocalResolutionKind::keep_cloud_copy);
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionKeepCloudBtn);

    conflictDecisionDisconnectBtn = button(hstring(conflict_decision_tr(
        L"Disconnect workspace", L"断开同步")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionDisconnectBtn, L"ConflictDecisionDisconnectBtn");
    conflictDecisionDisconnectBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && self->child) {
            self->safe([self] {
                self->hold_automatic_connection();
                self->stop_agent(false);
            });
        }
    });
    primaryActionsRow.Children().Append(conflictDecisionDisconnectBtn);

    // Cloud file inspection & copy-out row
    conflictDecisionOpenOriginalBtn = button(hstring(conflict_decision_tr(
        L"Open original file", L"定位原文件")));
    conflictDecisionOpenOriginalBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOpenOriginalBtn, L"ConflictDecisionOpenOriginalBtn");
    conflictDecisionOpenOriginalBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] {
                auto [r, s] = self->conflict_decision_resolve_workspace_paths();
                if (auto const* sel = self->conflict_decision_selected_cloud_item(); sel && sel->originalExists) {
                    self->conflict_decision_reveal_path_in_explorer(r, sel->fullOriginalPath);
                }
            });
        }
    });
    inspectActionsRow.Children().Append(conflictDecisionOpenOriginalBtn);

    conflictDecisionOpenConflictCopyBtn = button(hstring(conflict_decision_tr(
        L"Open conflict / archived copy", L"定位冲突/归档副本")));
    conflictDecisionOpenConflictCopyBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOpenConflictCopyBtn, L"ConflictDecisionOpenConflictCopyBtn");
    conflictDecisionOpenConflictCopyBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] {
                auto [r, s] = self->conflict_decision_resolve_workspace_paths();
                if (auto const* sel = self->conflict_decision_selected_cloud_item(); sel && sel->artifactExists) {
                    self->conflict_decision_reveal_path_in_explorer(r, sel->fullArtifactPath);
                }
            });
        }
    });
    inspectActionsRow.Children().Append(conflictDecisionOpenConflictCopyBtn);

    conflictDecisionOpenWorkArchiveBtn = button(hstring(conflict_decision_tr(
        L"Open .cloudsync-work archive folder", L"打开 .cloudsync-work 归档目录")));
    conflictDecisionOpenWorkArchiveBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOpenWorkArchiveBtn, L"ConflictDecisionOpenWorkArchiveBtn");
    conflictDecisionOpenWorkArchiveBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->conflict_decision_open_work_archive_in_explorer(); });
        }
    });
    inspectActionsRow.Children().Append(conflictDecisionOpenWorkArchiveBtn);

    conflictDecisionCopyOutBtn = button(hstring(conflict_decision_tr(
        L"Copy out to inspect…", L"复制出独立核对副本…")));
    conflictDecisionCopyOutBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionCopyOutBtn, L"ConflictDecisionCopyOutBtn");
    conflictDecisionCopyOutBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->conflict_decision_confirm_and_run_cloud_resolution_async(
                conflict_pending_decision_route::LocalResolutionKind::copy_out_to_inspect);
        }
    });
    inspectActionsRow.Children().Append(conflictDecisionCopyOutBtn);

    // Secondary actions row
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
    secondaryActionsRow.Children().Append(conflictDecisionHistoryBtn);

    conflictDecisionRecheckBtn = button(hstring(conflict_decision_tr(
        L"Read-only recheck", L"只读重新核查")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionRecheckBtn, L"ConflictDecisionRecheckBtn");
    conflictDecisionRecheckBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->conflict_decision_run_ordinary_readonly_recheck(); });
        }
    });
    secondaryActionsRow.Children().Append(conflictDecisionRecheckBtn);

    conflictDecisionOnlineRecycleBtn = button(hstring(conflict_decision_tr(
        L"Open online Recycle Bin / Trash", L"在线打开云端回收站")));
    conflictDecisionOnlineRecycleBtn.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionOnlineRecycleBtn, L"ConflictDecisionOnlineRecycleBtn");
    conflictDecisionOnlineRecycleBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->conflict_decision_open_online_recycle_in_browser(); });
        }
    });
    secondaryActionsRow.Children().Append(conflictDecisionOnlineRecycleBtn);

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
    secondaryActionsRow.Children().Append(conflictDecisionActivityBtn);

    conflictDecisionSettingsBtn = button(hstring(conflict_decision_tr(
        L"Connection settings", L"连接设置")));
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionSettingsBtn, L"ConflictDecisionSettingsBtn");
    conflictDecisionSettingsBtn.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->safe([self] { self->show_settings(1); });
        }
    });
    secondaryActionsRow.Children().Append(conflictDecisionSettingsBtn);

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
    secondaryActionsRow.Children().Append(conflictDecisionCopyResultBtn);

    body.Children().Append(conflictDecisionPrimaryRow);
    body.Children().Append(conflictDecisionInspectRow);
    body.Children().Append(conflictDecisionSecondaryRow);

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
    conflictDecisionResultList.SelectionChanged([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && !self->conflictDecisionUpdatingList) {
            const bool isCloudDecision =
                self->conflictDecisionRoute.situation ==
                    conflict_pending_decision_route::SituationKind::google_drive_conflict_pending ||
                self->conflictDecisionRoute.situation ==
                    conflict_pending_decision_route::SituationKind::onedrive_conflict_pending;
            if (!isCloudDecision || self->conflictDecisionCloudItems.empty()) return;
            const int idx = self->conflictDecisionResultList.SelectedIndex();
            if (idx >= 0 && static_cast<std::size_t>(idx) < self->conflictDecisionCloudItems.size() &&
                idx != self->conflictDecisionSelectedCloudIndex) {
                self->conflictDecisionSelectedCloudIndex = idx;
                self->conflictDecisionLastCloudActionNotice.clear();
                auto facts = self->conflict_decision_collect_facts();
                self->conflictDecisionRoute = conflict_pending_decision_route::classify(facts);
                self->conflict_decision_apply_button_visibility_and_state();
            }
        }
    });
    body.Children().Append(conflictDecisionResultList);

    conflictDecisionCard = card(body);
    conflictDecisionCard.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(
        conflictDecisionCard, L"ConflictDecisionCard");
    conflictDecisionCard.ActualThemeChanged([weak = get_weak()](FrameworkElement const&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && !self->rebuilding &&
            self->conflictDecisionWpsSettleBtn &&
            self->conflictDecisionWpsSettleBtn.Style() == nullptr) {
            apply_danger_button(self->conflictDecisionWpsSettleBtn, self->settings_theme());
        }
    });
    conflictDecisionCard.SizeChanged([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && !self->rebuilding) {
            self->conflict_decision_layout_action_grids();
        }
    });

    conflict_decision_sync_from_app();
    return conflictDecisionCard;
}
