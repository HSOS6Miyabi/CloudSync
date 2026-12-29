// Included inside struct App in windows/main.cpp (Squad 8B integration point).
// Self-contained WinUI 3 Fluent companion module for dual-slot storage capacity
// display (Row 1: Remote / Cloud Space, Row 2: Local Disk) in both the left-bottom
// sidebar card and the system tray popup panel.
//
// Prerequisites at file scope before struct App:
//   #include "dual_capacity_route.h"
//
// Invariants:
// - Both slots (Remote & Local) refresh concurrently on background threads with
//   independent generation fences and winrt::weak_ref (`get_weak()`) guards.
// - Local disk usage renders accurately even when remote is disconnected,
//   unsupported, or fails to respond.
// - Credentials (`CLOUDSYNC_TOKEN`, `RESTIC_PASSWORD`) are passed strictly via
//   sanitized child environment variables and wiped with SecureZeroMemory —
//   NEVER placed on command lines, tooltips, or logs.
// - Adaptive Light/Dark theme: zero hardcoded light/dark background colors;
//   8px Fluent rounded card border and theme-adaptive Accent/Warning/Critical
//   brushes.
// - Zero-breakage AutomationIds: preserves `SettingsStorageDetails`,
//   `CapacityRefreshButton`, `PanelStorageRefresh`, `SettingsStorageSummary`,
//   `PanelStorageSummary`, and adds explicit `DualCapacityRemote*` /
//   `DualCapacityLocal*` AutomationIds.

#ifndef CLOUDSYNC_DUAL_CAPACITY_ROUTE_H
#error "Include dual_capacity_route.h at file scope before including dual_capacity_view.h inside struct App."
#endif

struct DualCapacitySlotControls {
    StackPanel container{nullptr};
    FontIcon icon{nullptr};
    TextBlock title{nullptr};
    TextBlock summary{nullptr};
    ProgressBar bar{nullptr};
    TextBlock inlineMeta{nullptr};
    TextBlock detail{nullptr};
    TextBlock source{nullptr};
};

struct DualCapacityView {
    Border card{nullptr};
    TextBlock headerTitle{nullptr};
    ProgressRing progress{nullptr};
    Button refresh{nullptr};
    DualCapacitySlotControls remote{};
    DualCapacitySlotControls local{};
    Expander detailsExpander{nullptr};
    TextBlock status{nullptr};
    bool compact = true;
    bool sidebarView = false;
};

DualCapacityView dualCapacitySettings{}, dualCapacityPanel{};
dual_capacity::DualSlotFence dualCapacityFence{};
dual_capacity::DualCapacityScope dualCapacityScope{};
dual_capacity::SlotReport dualRemoteReport{}, dualLocalReport{};
bool dualRemoteBusy = false, dualLocalBusy = false;
uint64_t nextDualRemotePoll = 0, nextDualLocalPoll = 0;

static dual_capacity::SlotReport dual_capacity_from_info(CapacityInfo const& info) {
    dual_capacity::SlotReport r{};
    r.state = info.state;
    r.backend = info.backend;
    r.source = info.source;
    r.detail = info.detail;
    r.error = info.error;
    r.valid = info.valid;
    r.has_total = info.hasTotal;
    r.has_used = info.hasUsed;
    r.has_free = info.hasFree;
    r.has_percent = info.hasPercent;
    r.has_workspace = info.hasWorkspace;
    r.total = info.total;
    r.used = info.used;
    r.free = info.free;
    r.workspace = info.workspace;
    r.collected_at = info.collectedAt;
    r.percent = info.percent;
    return r;
}

static std::string dual_capacity_extract_json_line(std::string const& raw) {
    std::size_t end = raw.size();
    while (end > 0 && (raw[end - 1] == '\r' || raw[end - 1] == '\n' ||
                       raw[end - 1] == ' ' || raw[end - 1] == '\t')) {
        --end;
    }
    if (end == 0) return {};
    std::size_t lineStart = raw.rfind('\n', end - 1);
    lineStart = (lineStart == std::string::npos) ? 0 : (lineStart + 1);
    while (lineStart < end && (raw[lineStart] == ' ' || raw[lineStart] == '\t' || raw[lineStart] == '\r')) {
        ++lineStart;
    }
    if (lineStart < end && raw[lineStart] == '{') {
        return raw.substr(lineStart, end - lineStart);
    }
    return raw;
}

// Runs `cloudsync.exe <arguments>` for storage-usage probes while passing
// secrets strictly via environment variables (CLOUDSYNC_TOKEN / RESTIC_PASSWORD)
// and wiping all secret buffers immediately with SecureZeroMemory.
std::string dual_capacity_run_agent(
    std::wstring const& arguments,
    std::wstring tokenSecret,
    std::wstring passwordSecret,
    std::wstring const& storagePath,
    DWORD timeoutMs = 45000) {
    struct WStringWipe {
        std::wstring& s;
        ~WStringWipe() {
            if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
        }
    };
    struct WVecWipe {
        std::vector<wchar_t>& v;
        ~WVecWipe() {
            if (!v.empty()) SecureZeroMemory(v.data(), v.size() * sizeof(wchar_t));
        }
    };
    struct HandleGuard {
        HANDLE value = nullptr;
        HandleGuard() = default;
        explicit HandleGuard(HANDLE h) noexcept : value(h) {}
        HandleGuard(HandleGuard const&) = delete;
        HandleGuard& operator=(HandleGuard const&) = delete;
        ~HandleGuard() {
            if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        }
    };

    WStringWipe tokenGuard{tokenSecret};
    WStringWipe passwordGuard{passwordSecret};

    desktop_ipc::external_command_gate commandAdmission;
    if (!commandAdmission) {
        throw std::runtime_error("quota-command");
    }

    auto exe = executable_dir() / L"cloudsync.exe";
    auto cmd = quote(exe.wstring()) + L" " + arguments;
    auto env = child_environment(tokenSecret, passwordSecret, storagePath, L"", nullptr);
    WVecWipe envGuard{env};

    if (!tokenSecret.empty()) SecureZeroMemory(tokenSecret.data(), tokenSecret.size() * sizeof(wchar_t));
    if (!passwordSecret.empty()) SecureZeroMemory(passwordSecret.data(), passwordSecret.size() * sizeof(wchar_t));
    tokenSecret.clear();
    passwordSecret.clear();

    SECURITY_ATTRIBUTES sa{sizeof(sa), nullptr, TRUE};
    HandleGuard reader, writer;
    if (!CreatePipe(&reader.value, &writer.value, &sa, 0)) {
        throw std::runtime_error("quota-command");
    }
    SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = writer.value;
    si.hStdError = writer.value;

    PROCESS_INFORMATION pi{};
    BOOL ok = CreateProcessW(
        exe.c_str(),
        cmd.data(),
        nullptr,
        nullptr,
        TRUE,
        CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
        env.data(),
        exe.parent_path().c_str(),
        &si,
        &pi);
    if (!env.empty()) SecureZeroMemory(env.data(), env.size() * sizeof(wchar_t));
    env.clear();
    CloseHandle(writer.value);
    writer.value = nullptr;

    if (!ok) {
        throw std::runtime_error("quota-command");
    }

    HandleGuard process{pi.hProcess};
    CloseHandle(pi.hThread);

    std::string out;
    char buf[8192];
    bool truncated = false;
    const auto deadline = GetTickCount64() + timeoutMs;
    for (;;) {
        DWORD available = 0;
        if (GetTickCount64() >= deadline) {
            TerminateProcess(process.value, ERROR_TIMEOUT);
            throw std::runtime_error("quota-timeout");
        }
        if (!PeekNamedPipe(reader.value, nullptr, 0, nullptr, &available, nullptr)) break;
        if (!available) {
            if (WaitForSingleObject(process.value, 40) == WAIT_TIMEOUT) continue;
            if (!PeekNamedPipe(reader.value, nullptr, 0, nullptr, &available, nullptr) || !available) break;
        }
        DWORD n = 0;
        DWORD amount = std::min<DWORD>(available, static_cast<DWORD>(sizeof(buf)));
        if (!ReadFile(reader.value, buf, amount, &n, nullptr) || !n) break;
        if (out.size() + n <= 16 * 1024 * 1024) {
            out.append(buf, n);
        } else {
            truncated = true;
        }
    }

    if (WaitForSingleObject(process.value, 5000) == WAIT_TIMEOUT) {
        TerminateProcess(process.value, ERROR_TIMEOUT);
        throw std::runtime_error("quota-timeout");
    }
    DWORD exitCode = 1;
    GetExitCodeProcess(process.value, &exitCode);
    if (exitCode != 0) {
        throw std::runtime_error(out.empty() ? "quota-command" : out);
    }
    if (truncated) {
        throw std::runtime_error("quota-command");
    }
    return out;
}

dual_capacity::DualCapacityScope capture_dual_capacity_scope() const {
    dual_capacity::DualCapacityScope scope{};
    const bool hasChild = (child != nullptr);
    scope.mode = hasChild && connectedWorkspaceMode >= 0 ? connectedWorkspaceMode : mode();
    scope.connected = hasChild && capacityConnectionConfirmed;
    scope.connecting = hasChild && !capacityConnectionConfirmed;

    // Local workspace root is resolved independently of remote connection state.
    if (hasChild && !activeRoot.empty()) {
        scope.workspace_root = activeRoot.wstring();
    } else if (root) {
        scope.workspace_root = trim_copy(std::wstring(root.Text()));
    }

    if (scope.mode == 0) {
        scope.server_url = hasChild && !activeEndpoint.empty()
            ? activeEndpoint
            : (server ? trim_copy(std::wstring(server.Text())) : std::wstring{});
        scope.remote_backend = L"server";
    } else {
        if (!activeConfig.empty()) {
            scope.storage_config = activeConfig;
        } else if (!capacityConnection.config.empty()) {
            scope.storage_config = capacityConnection.config;
        } else if (storageConfig) {
            scope.storage_config = trim_copy(std::wstring(storageConfig.Text()));
        }

        if (scope.mode == 2 && scope.storage_config.empty()) {
            scope.restic_repo = hasChild && !activeEndpoint.empty()
                ? activeEndpoint
                : (server ? trim_copy(std::wstring(server.Text())) : std::wstring{});
        }

        if (!capacityConnection.backend.empty()) {
            scope.remote_backend = capacityConnection.backend;
        } else if (scope.mode == 3) {
            scope.remote_backend = L"wps";
        } else if (scope.mode == 2) {
            scope.remote_backend = L"restic";
        } else if (scope.mode == dual_capacity::google_drive_mode) {
            scope.remote_backend = L"google-drive";
        } else if (scope.mode == dual_capacity::onedrive_mode) {
            scope.remote_backend = L"onedrive";
        } else if (!scope.storage_config.empty()) {
            try {
                std::error_code ec;
                if (fs::is_regular_file(fs::path(scope.storage_config), ec) && !ec) {
                    auto json = read_storage_json(fs::path(scope.storage_config));
                    scope.remote_backend = std::wstring(json.GetNamedString(L"backend"));
                }
            } catch (...) {
            }
        }
    }
    return scope;
}

UIElement make_dual_capacity_view(DualCapacityView& view, bool compact, bool sidebarView = false) {
    view.compact = compact;
    view.sidebarView = sidebarView;

    const ElementTheme initialTheme = (compact && !sidebarView) ? panel_theme() : settings_theme();
    const bool zh = ui::chinese();

    // Native Windows 11 WinUI 3 Fluent 8px rounded card with theme-adaptive translucent surface.
    auto outer = Border();
    outer.CornerRadius({8, 8, 8, 8});
    outer.BorderThickness({1, 1, 1, 1});
    outer.BorderBrush(brush(128, 128, 128, 36));
    outer.Background(brush(128, 128, 128, 10));
    outer.Padding(compact ? Thickness{10, 8, 10, 8} : Thickness{12, 10, 12, 10});
    Automation::AutomationProperties::SetAutomationId(outer, dual_capacity::automation_ids::card);
    view.card = outer;

    auto content = StackPanel();
    content.Spacing(compact ? 6 : 8);

    // Compact card header: title + loading ring + refresh button.
    auto header = Grid();
    header.ColumnSpacing(6);
    col_def(header, GridUnitType::Star);
    col_def(header, GridUnitType::Auto);
    col_def(header, GridUnitType::Auto);

    view.headerTitle = raw_text(hstring(zh ? L"存储空间" : L"Storage"), compact ? 12 : 14, true);
    view.headerTitle.VerticalAlignment(VerticalAlignment::Center);
    ellipsis(view.headerTitle);
    Automation::AutomationProperties::SetAutomationId(
        view.headerTitle,
        hstring((compact && !sidebarView)
            ? dual_capacity::automation_ids::summary_panel
            : dual_capacity::automation_ids::summary_sidebar));
    header.Children().Append(view.headerTitle);

    view.progress = ProgressRing();
    view.progress.Width(compact ? 14 : 16);
    view.progress.Height(compact ? 14 : 16);
    view.progress.IsActive(false);
    view.progress.Visibility(Visibility::Collapsed);
    view.progress.VerticalAlignment(VerticalAlignment::Center);
    Grid::SetColumn(view.progress, 1);
    header.Children().Append(view.progress);

    view.refresh = icon_button(L"Refresh storage usage", L"\uE72C");
    view.refresh.Padding(compact ? Thickness{5, 4, 5, 4} : Thickness{8, 6, 8, 6});
    view.refresh.VerticalAlignment(VerticalAlignment::Center);
    Grid::SetColumn(view.refresh, 2);
    Automation::AutomationProperties::SetAutomationId(
        view.refresh,
        hstring((compact && !sidebarView)
            ? dual_capacity::automation_ids::refresh_panel
            : dual_capacity::automation_ids::refresh_sidebar));
    view.refresh.Click([weak = get_weak()](auto&&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->refresh_dual_capacity(true, true, true);
        }
    });
    header.Children().Append(view.refresh);
    content.Children().Append(header);

    auto makeSlot = [&](DualCapacitySlotControls& slot,
                        wchar_t const* iconGlyph,
                        wchar_t const* rowId,
                        wchar_t const* iconId,
                        wchar_t const* titleId,
                        wchar_t const* summaryId,
                        wchar_t const* barId,
                        wchar_t const* metaId) {
        slot.container = StackPanel();
        slot.container.Spacing(compact ? 2 : 4);
        Automation::AutomationProperties::SetAutomationId(slot.container, rowId);

        auto top = Grid();
        top.ColumnSpacing(6);
        col_def(top, GridUnitType::Auto);
        col_def(top, GridUnitType::Star);

        slot.icon = glyph(iconGlyph, compact ? 13 : 15);
        slot.icon.VerticalAlignment(VerticalAlignment::Center);
        slot.icon.Foreground(accent_brush(initialTheme));
        Automation::AutomationProperties::SetAutomationId(slot.icon, iconId);
        top.Children().Append(slot.icon);

        slot.title = raw_text(L"", compact ? 11.5 : 13, true);
        slot.title.VerticalAlignment(VerticalAlignment::Center);
        ellipsis(slot.title);
        Grid::SetColumn(slot.title, 1);
        Automation::AutomationProperties::SetAutomationId(slot.title, titleId);
        top.Children().Append(slot.title);
        slot.container.Children().Append(top);

        slot.summary = raw_text(L"", compact ? 11 : 12, false);
        slot.summary.TextWrapping(TextWrapping::Wrap);
        if (compact) {
            slot.summary.MaxLines(2);
            slot.summary.TextTrimming(TextTrimming::CharacterEllipsis);
        }
        Automation::AutomationProperties::SetAutomationId(slot.summary, summaryId);
        slot.container.Children().Append(slot.summary);

        slot.bar = ProgressBar();
        slot.bar.Minimum(0);
        slot.bar.Maximum(100);
        slot.bar.Value(0);
        slot.bar.Height(compact ? 4 : 6);
        slot.bar.Foreground(accent_brush(initialTheme));
        slot.bar.Visibility(Visibility::Collapsed);
        slot.bar.Margin(Thickness{0, 2, 0, 1});
        Automation::AutomationProperties::SetAutomationId(slot.bar, barId);
        slot.container.Children().Append(slot.bar);

        slot.inlineMeta = raw_subdued(L"", compact ? 10.5 : 11.5);
        ellipsis(slot.inlineMeta);
        slot.inlineMeta.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(slot.inlineMeta, metaId);
        slot.container.Children().Append(slot.inlineMeta);

        content.Children().Append(slot.container);
    };

    // Row 1: Remote / Cloud Space (Cloud glyph U+E753).
    makeSlot(
        view.remote,
        L"\uE753",
        dual_capacity::automation_ids::remote_row,
        dual_capacity::automation_ids::remote_icon,
        dual_capacity::automation_ids::remote_title,
        dual_capacity::automation_ids::remote_summary,
        dual_capacity::automation_ids::remote_bar,
        dual_capacity::automation_ids::remote_meta);

    // Subtle theme-adaptive divider between Remote and Local rows.
    auto divider = Border();
    divider.Height(1);
    divider.Background(brush(128, 128, 128, 28));
    divider.Margin(Thickness{0, 1, 0, 1});
    content.Children().Append(divider);

    // Row 2: Local Disk (HardDrive glyph U+EDA2).
    makeSlot(
        view.local,
        L"\uEDA2",
        dual_capacity::automation_ids::local_row,
        dual_capacity::automation_ids::local_icon,
        dual_capacity::automation_ids::local_title,
        dual_capacity::automation_ids::local_summary,
        dual_capacity::automation_ids::local_bar,
        dual_capacity::automation_ids::local_workspace);

    // Collapsible details section (sidebar keeps legacy `SettingsStorageDetails` Expander).
    auto detailHost = sidebarView ? StackPanel() : content;
    if (sidebarView) detailHost.Spacing(4);

    auto makeDetailBlock = [&](wchar_t const* id) {
        auto tb = raw_subdued(L"", compact ? 11 : 12);
        tb.TextWrapping(TextWrapping::Wrap);
        tb.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(tb, id);
        detailHost.Children().Append(tb);
        return tb;
    };

    view.remote.detail = makeDetailBlock(dual_capacity::automation_ids::remote_detail);
    view.remote.source = makeDetailBlock(dual_capacity::automation_ids::remote_source);
    view.local.detail = makeDetailBlock(dual_capacity::automation_ids::local_detail);
    view.local.source = makeDetailBlock(dual_capacity::automation_ids::local_source);

    view.status = raw_subdued(L"", compact ? 11 : 12);
    view.status.TextWrapping(TextWrapping::Wrap);
    view.status.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(view.status, dual_capacity::automation_ids::status_text);
    Automation::AutomationProperties::SetLiveSetting(view.status, Automation::Peers::AutomationLiveSetting::Polite);
    detailHost.Children().Append(view.status);

    if (sidebarView) {
        auto more = Expander();
        auto expHeader = TextBlock();
        expHeader.Text(ui::htr(L"Storage details"));
        expHeader.FontSize(11.5);
        expHeader.TextWrapping(TextWrapping::Wrap);
        expHeader.TextTrimming(TextTrimming::None);
        more.Header(expHeader);
        more.HorizontalAlignment(HorizontalAlignment::Stretch);
        more.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        more.IsExpanded(false);
        more.Padding(Thickness{6, 4, 6, 4});
        Automation::AutomationProperties::SetAutomationId(more, dual_capacity::automation_ids::details_expander);
        Automation::AutomationProperties::SetName(more, ui::htr(L"Storage details"));
        ToolTipService::SetToolTip(more, box_value(ui::htr(L"Storage details")));
        more.Content(detailHost);
        view.detailsExpander = more;
        content.Children().Append(more);
    }

    outer.Child(content);
    return outer;
}

static std::wstring dual_capacity_slot_heading(
    dual_capacity::DualCapacityScope const& scope,
    dual_capacity::SlotDisplayModel const& model,
    bool isRemote,
    bool zh) {
    if (isRemote) {
        return model.title;
    }
    if (scope.mode == dual_capacity::google_drive_mode ||
        scope.mode == dual_capacity::onedrive_mode) {
        return std::wstring(dual_capacity::local_slot_subtitle(zh));
    }
    return model.title;
}

void apply_dual_capacity_surface(DualCapacityView& v, ElementTheme theme) {
    if (!v.card || !v.remote.title || !v.local.title) return;

    const bool zh = ui::chinese();
    const bool traySurface = (v.compact && !v.sidebarView);
    const bool hasLocalRoot = dual_capacity::valid_cli_arg_chars(dualCapacityScope.workspace_root);

    auto remoteDisplay = dual_capacity::format_remote_slot(dualCapacityScope, dualRemoteReport, dualRemoteBusy, zh);
    auto localDisplay = dual_capacity::format_local_slot(hasLocalRoot, dualLocalReport, dualLocalBusy, zh);

    if (v.headerTitle) {
        v.headerTitle.Text(hstring(zh ? L"存储空间" : L"Storage"));
    }

    auto applySlot = [&](DualCapacitySlotControls& ctrl,
                         dual_capacity::SlotDisplayModel const& model,
                         bool isRemote) {
        auto heading = dual_capacity_slot_heading(dualCapacityScope, model, isRemote, zh);
        ctrl.title.Text(hstring(heading));
        ctrl.summary.Text(hstring(model.summary));

        // Icon and summary foreground strictly use theme-adaptive semantic brushes.
        if (model.is_error || model.is_over_quota) {
            ctrl.icon.Foreground(critical_brush(theme));
            ctrl.summary.Foreground(critical_brush(theme));
        } else if (model.is_warning) {
            ctrl.icon.Foreground(warning_brush(theme));
            ctrl.summary.ClearValue(TextBlock::ForegroundProperty());
        } else if (model.is_muted) {
            ctrl.icon.Foreground(subdued_brush(theme));
            ctrl.summary.Foreground(subdued_brush(theme));
        } else {
            ctrl.icon.Foreground(isRemote ? accent_brush(theme) : subdued_brush(theme));
            ctrl.summary.ClearValue(TextBlock::ForegroundProperty());
        }

        // ProgressBar: strictly hidden when backend doesn't report total_bytes (no fake bar!).
        ctrl.bar.Visibility(model.show_bar ? Visibility::Visible : Visibility::Collapsed);
        ctrl.bar.Value(model.show_bar ? model.bar_percent : 0.0);
        ctrl.bar.Foreground(
            model.is_over_quota ? critical_brush(theme)
                                : (model.is_warning ? warning_brush(theme) : accent_brush(theme)));
        Automation::AutomationProperties::SetName(ctrl.bar, hstring(heading));
        Automation::AutomationProperties::SetHelpText(ctrl.bar, hstring(model.summary));

        // Inline meta (e.g., local workspace footprint or remote over-quota/scope badge).
        ctrl.inlineMeta.Text(hstring(model.inline_meta));
        ctrl.inlineMeta.Visibility(!model.inline_meta.empty() ? Visibility::Visible : Visibility::Collapsed);
        if (model.is_over_quota) {
            ctrl.inlineMeta.Foreground(critical_brush(theme));
        } else {
            ctrl.inlineMeta.ClearValue(TextBlock::ForegroundProperty());
        }

        // Full details shown inside SettingsStorageDetails expander (or full view), collapsed in compact tray.
        const bool showDetailRows = !traySurface;
        ctrl.detail.Text(hstring(model.detail));
        ctrl.detail.Visibility((showDetailRows && !model.detail.empty()) ? Visibility::Visible : Visibility::Collapsed);
        if (model.is_error) {
            ctrl.detail.Foreground(critical_brush(theme));
        } else {
            ctrl.detail.ClearValue(TextBlock::ForegroundProperty());
        }

        ctrl.source.Text(hstring(model.source_line));
        ctrl.source.Visibility((showDetailRows && !model.source_line.empty()) ? Visibility::Visible : Visibility::Collapsed);

        auto tip = hstring(model.tooltip);
        Automation::AutomationProperties::SetName(ctrl.container, hstring(heading));
        Automation::AutomationProperties::SetHelpText(ctrl.container, tip);
        Automation::AutomationProperties::SetHelpText(ctrl.summary, tip);
        ToolTipService::SetToolTip(ctrl.container, box_value(tip));
        ToolTipService::SetToolTip(ctrl.summary, box_value(tip));
    };

    applySlot(v.remote, remoteDisplay, true);
    applySlot(v.local, localDisplay, false);

    // Combined status note (for sidebar expander / full view) and combined header tooltip.
    std::wstring statusText;
    if (!remoteDisplay.status_line.empty()) statusText = remoteDisplay.status_line;
    if (!localDisplay.status_line.empty()) {
        if (!statusText.empty()) statusText += L"\n";
        statusText += localDisplay.status_line;
    }
    v.status.Text(hstring(statusText));
    v.status.Visibility((!traySurface && !statusText.empty()) ? Visibility::Visible : Visibility::Collapsed);

    auto combinedTip = hstring(dual_capacity::build_combined_tooltip(remoteDisplay, localDisplay));
    if (v.headerTitle) {
        Automation::AutomationProperties::SetHelpText(v.headerTitle, combinedTip);
        ToolTipService::SetToolTip(v.headerTitle, box_value(combinedTip));
    }

    const bool anyLoading = dualRemoteBusy || dualLocalBusy;
    v.progress.IsActive(anyLoading);
    v.progress.Visibility(anyLoading ? Visibility::Visible : Visibility::Collapsed);

    const bool canRefreshRemote = dualCapacityScope.connected && !dualRemoteBusy;
    const bool canRefreshLocal = hasLocalRoot && !dualLocalBusy;
    v.refresh.IsEnabled(!quitting && (canRefreshRemote || canRefreshLocal));
}

void apply_dual_capacity() {
    apply_dual_capacity_surface(dualCapacitySettings, settings_theme());
    apply_dual_capacity_surface(dualCapacityPanel, panel_theme());
}

void reset_dual_capacity_connection(bool awaitingConnection = false) {
    dualCapacityFence.invalidate_remote();
    dualRemoteBusy = false;
    nextDualRemotePoll = 0;
    dualRemoteReport = dual_capacity::SlotReport{};
    dualRemoteReport.state = awaitingConnection ? L"connecting" : L"disconnected";

    auto nextScope = capture_dual_capacity_scope();
    const bool localRootChanged = (nextScope.workspace_root != dualCapacityScope.workspace_root);
    dualCapacityScope = std::move(nextScope);

    if (localRootChanged) {
        dualCapacityFence.invalidate_local();
        dualLocalBusy = false;
        nextDualLocalPoll = 0;
        dualLocalReport = dual_capacity::SlotReport{};
    }

    apply_dual_capacity();

    // Local disk stays independent: refresh local slot immediately if workspace directory is valid.
    if (!quitting && dual_capacity::valid_cli_arg_chars(dualCapacityScope.workspace_root) &&
        (localRootChanged || !dualLocalReport.valid)) {
        refresh_dual_local_async(false);
    }
}

winrt::fire_and_forget refresh_dual_remote_async(bool announce = false) {
    if (dualRemoteBusy || quitting) co_return;
    auto weak = get_weak();
    winrt::apartment_context ui;

    auto scope = capture_dual_capacity_scope();
    dualCapacityScope = scope;

    if (!child || !scope.connected) {
        dualRemoteReport = dual_capacity::SlotReport{};
        dualRemoteReport.state = (child && scope.connecting) ? L"connecting" : L"disconnected";
        nextDualRemotePoll = unix_time() + 30;
        apply_dual_capacity();
        co_return;
    }

    if (auto phase = CapacityRequestFence::unavailable_child_phase(
            capacityConnectionConfirmed, WaitForSingleObject(child, 0))) {
        dualRemoteReport = dual_capacity::SlotReport{};
        dualRemoteReport.state = phase;
        nextDualRemotePoll = unix_time() + 30;
        apply_dual_capacity();
        co_return;
    }

    // Reuse fresh SFTP volume snapshot observed by the live agent when available.
    if (scope.mode == 1 && scope.remote_backend == L"sftp" && !announce) {
        auto sample = sftpVolumeSnapshot.current(capacityFence.generation, currentChildPid);
        if (sample && sample->observedAt + 300 > unix_time() && sample->observedAt >= dualRemoteReport.collected_at) {
            dual_capacity::SlotReport initial{};
            initial.valid = true;
            initial.state = L"ok";
            initial.backend = L"sftp";
            initial.source = L"sftp-volume";
            initial.has_total = true;
            initial.total = sample->volume.total;
            initial.has_free = true;
            initial.free = sample->volume.available;
            initial.collected_at = sample->observedAt;
            initial.detail = L"sftp-filesystem";
            if (dual_capacity::validate_slot_report(initial)) {
                dualRemoteReport = std::move(initial);
                nextDualRemotePoll = sample->observedAt + 300;
                apply_dual_capacity();
                co_return;
            }
        }
    }

    auto plan = dual_capacity::build_remote_query_plan(scope, true);
    if (!plan.executable) {
        dualRemoteReport = dual_capacity::SlotReport{};
        dualRemoteReport.state = L"unsupported";
        dualRemoteReport.backend = plan.expected_backend;
        dualRemoteReport.detail = ui::chinese() ? plan.unavailable_reason_zh : plan.unavailable_reason_en;
        nextDualRemotePoll = unix_time() + 60;
        apply_dual_capacity();
        co_return;
    }

    // Collect secrets ONLY on UI thread; passed exclusively via environment variables.
    std::wstring tokenSecret;
    std::wstring passwordSecret;
    if (plan.pass_cloudsync_token_env) {
        tokenSecret = token ? std::wstring(token.Password()) : std::wstring{};
        if (tokenSecret.empty()) tokenSecret = load_secret(L"Token");
    }
    if (plan.pass_restic_password_env) {
        passwordSecret = repositoryPassword ? std::wstring(repositoryPassword.Password()) : std::wstring{};
        if (passwordSecret.empty()) passwordSecret = load_secret(L"RepositoryPassword");
    }

    auto ticket = dualCapacityFence.remote.begin();
    dualRemoteBusy = true;
    apply_dual_capacity();

    CapacityInfo parsed{};
    std::wstring failureCode;
    bool configPinOk = true;
    const auto scopeCopy = capacityConnection;

    co_await winrt::resume_background();
    try {
        winrt::handle pinnedConfig{};
        if (plan.kind == dual_capacity::RemoteQueryKind::StorageConfig && !plan.config_path.empty()) {
            HANDLE h = CreateFileW(
                plan.config_path.c_str(),
                GENERIC_READ,
                FILE_SHARE_READ,
                nullptr,
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                nullptr);
            if (h == INVALID_HANDLE_VALUE) {
                configPinOk = false;
                failureCode = L"quota-config-invalid";
            } else {
                pinnedConfig.attach(h);
                if (!scopeCopy.config.empty() && scopeCopy.config == plan.config_path && !scopeCopy.stable()) {
                    configPinOk = false;
                    failureCode = L"quota-config-invalid";
                }
            }
        }
        if (configPinOk) {
            auto raw = dual_capacity_run_agent(
                plan.arguments,
                std::move(tokenSecret),
                std::move(passwordSecret),
                plan.config_path);
            parsed = parse_capacity(dual_capacity_extract_json_line(raw));
        }
    } catch (std::exception const& ex) {
        std::string_view reason = ex.what();
        if (reason == "quota-timeout") {
            failureCode = L"quota-timeout";
        } else if (reason == "quota-auth-failed") {
            failureCode = L"quota-auth-failed";
        } else if (reason == "onedrive-auth") {
            failureCode = L"onedrive-auth";
        } else if (reason == "google-drive-auth") {
            failureCode = L"google-drive-auth";
        } else if (reason.starts_with("A saved storage credential")) {
            failureCode = L"quota-credential";
        } else {
            failureCode = L"quota-command";
        }
    } catch (...) {
        failureCode = L"quota-command";
    }
    if (!tokenSecret.empty()) SecureZeroMemory(tokenSecret.data(), tokenSecret.size() * sizeof(wchar_t));
    if (!passwordSecret.empty()) SecureZeroMemory(passwordSecret.data(), passwordSecret.size() * sizeof(wchar_t));

    co_await ui;
    auto self = weak.get();
    if (!self || self->quitting || !self->dualCapacityFence.remote.accepts(ticket)) co_return;
    self->dualRemoteBusy = false;

    if (!self->child || !self->capacityConnectionConfirmed) {
        self->dualRemoteReport = dual_capacity::SlotReport{};
        self->dualRemoteReport.state = self->child ? L"connecting" : L"disconnected";
        self->nextDualRemotePoll = unix_time() + 30;
        self->apply_dual_capacity();
        co_return;
    }

    if (!failureCode.empty()) {
        self->dualRemoteReport = dual_capacity::SlotReport{};
        self->dualRemoteReport.state = L"error";
        self->dualRemoteReport.backend = plan.expected_backend;
        self->dualRemoteReport.detail = failureCode;
    } else {
        auto report = dual_capacity_from_info(parsed);
        if (report.backend.empty()) report.backend = plan.expected_backend;
        if (!dual_capacity::validate_slot_report(report)) {
            dual_capacity::SlotReport err{};
            err.state = L"error";
            err.backend = plan.expected_backend;
            err.detail = report.detail.empty() ? L"quota-invalid" : report.detail;
            self->dualRemoteReport = std::move(err);
        } else {
            self->dualRemoteReport = std::move(report);
        }
    }

    self->nextDualRemotePoll = unix_time() + 300;
    self->apply_dual_capacity();
    if (announce) {
        trace("dual-capacity remote: " + to_string(hstring(self->dualRemoteReport.state)));
    }
}

winrt::fire_and_forget refresh_dual_local_async(bool announce = false) {
    if (dualLocalBusy || quitting) co_return;
    auto weak = get_weak();
    winrt::apartment_context ui;

    auto scope = capture_dual_capacity_scope();
    dualCapacityScope.workspace_root = scope.workspace_root;

    auto plan = dual_capacity::build_local_query_plan(scope.workspace_root);
    if (!plan.executable) {
        dualLocalReport = dual_capacity::SlotReport{};
        dualLocalReport.state = L"unknown";
        nextDualLocalPoll = unix_time() + 30;
        apply_dual_capacity();
        co_return;
    }

    auto ticket = dualCapacityFence.local.begin();
    dualLocalBusy = true;
    apply_dual_capacity();

    CapacityInfo parsed{};
    std::wstring failureDetail;

    co_await winrt::resume_background();
    try {
        bool ipcOk = plan.allow_ipc && desktop_ipc::storage_usage_root(plan.workspace_root, parsed);
        if (!ipcOk) {
            desktop_ipc::record_fallback();
            auto raw = dual_capacity_run_agent(plan.arguments, {}, {}, {});
            parsed = parse_capacity(dual_capacity_extract_json_line(raw));
        }
    } catch (std::exception const& ex) {
        std::string_view reason = ex.what();
        failureDetail = (reason == "quota-timeout") ? L"quota-timeout" : L"quota-command";
    } catch (...) {
        failureDetail = L"quota-command";
    }

    co_await ui;
    auto self = weak.get();
    if (!self || self->quitting || !self->dualCapacityFence.local.accepts(ticket)) co_return;
    self->dualLocalBusy = false;

    if (!failureDetail.empty()) {
        self->dualLocalReport = dual_capacity::SlotReport{};
        self->dualLocalReport.state = L"error";
        self->dualLocalReport.backend = L"local";
        self->dualLocalReport.source = L"local-volume";
        self->dualLocalReport.detail = failureDetail;
    } else {
        auto report = dual_capacity_from_info(parsed);
        if (!dual_capacity::validate_slot_report(report) ||
            report.backend != L"local" || report.source != L"local-volume") {
            self->dualLocalReport = dual_capacity::SlotReport{};
            self->dualLocalReport.state = L"error";
            self->dualLocalReport.backend = L"local";
            self->dualLocalReport.source = L"local-volume";
            self->dualLocalReport.error = ui::chinese()
                ? L"无法核实当前工作区所在的本地磁盘卷容量。"
                : L"Could not verify local volume capacity for this workspace.";
        } else {
            self->dualLocalReport = std::move(report);
        }
    }

    self->nextDualLocalPoll = unix_time() + 30;
    self->apply_dual_capacity();
    if (announce) {
        trace("dual-capacity local: " + to_string(hstring(self->dualLocalReport.state)));
    }
}

void refresh_dual_capacity(bool announce = false, bool refreshRemote = true, bool refreshLocal = true) {
    if (quitting) return;
    dualCapacityScope = capture_dual_capacity_scope();
    if (refreshRemote) refresh_dual_remote_async(announce);
    if (refreshLocal) refresh_dual_local_async(announce);
}

void poll_dual_capacity(bool visible) {
    if (quitting) return;
    const auto now = unix_time();
    dualCapacityScope = capture_dual_capacity_scope();

    const bool hasLocalRoot = dual_capacity::valid_cli_arg_chars(dualCapacityScope.workspace_root);
    if (visible && hasLocalRoot && !dualLocalBusy && now >= nextDualLocalPoll) {
        nextDualLocalPoll = now + 30;
        refresh_dual_local_async(false);
    }

    const bool wantRemotePoll =
        visible ||
        dualCapacityScope.mode == 3 ||
        dualCapacityScope.mode == dual_capacity::google_drive_mode ||
        dualCapacityScope.mode == dual_capacity::onedrive_mode;
    if (wantRemotePoll && dualCapacityScope.connected && !dualRemoteBusy && now >= nextDualRemotePoll) {
        nextDualRemotePoll = now + 300;
        refresh_dual_remote_async(false);
    }
}
