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
    TextBlock percent{nullptr};
    TextBlock summary{nullptr};
    ProgressBar bar{nullptr};
    TextBlock inlineMeta{nullptr};
    TextBlock detail{nullptr};
    TextBlock source{nullptr};
};

struct DualCapacityView {
    Border card{nullptr};
    Border divider{nullptr};
    TextBlock headerTitle{nullptr};
    ProgressRing progress{nullptr};
    Button refresh{nullptr};
    FontIcon refreshIcon{nullptr};
    DualCapacitySlotControls remote{};
    DualCapacitySlotControls local{};
    Expander detailsExpander{nullptr};
    TextBlock expHeader{nullptr};
    TextBlock status{nullptr};
    bool compact = true;
    bool sidebarView = false;
};

struct DualCapacityBackendCache {
    std::wstring path;
    uint64_t size = 0;
    uint64_t writeTime = 0;
    std::wstring backend;
};

DualCapacityView dualCapacitySettings{}, dualCapacityPanel{};
dual_capacity::DualSlotFence dualCapacityFence{};
dual_capacity::DualCapacityScope dualCapacityScope{};
dual_capacity::SlotReport dualRemoteReport{}, dualLocalReport{};
bool dualRemoteBusy = false, dualLocalBusy = false;
uint64_t nextDualRemotePoll = 0, nextDualLocalPoll = 0;
mutable DualCapacityBackendCache dualCapacityBackendCache{};

static Brush dual_capacity_theme_brush(
    wchar_t const* resourceKey,
    ElementTheme theme,
    winrt::Windows::UI::Color darkFallback,
    winrt::Windows::UI::Color lightFallback) {
    try {
        if (auto app = Application::Current()) {
            auto themeKey = box_value(hstring(theme == ElementTheme::Dark ? L"Dark" : L"Light"));
            auto resKey = box_value(hstring(resourceKey));
            auto tryDict = [&](ResourceDictionary const& dict) -> Brush {
                if (!dict) return nullptr;
                if (auto td = dict.ThemeDictionaries()) {
                    if (auto foundTheme = td.TryLookup(themeKey)) {
                        if (auto themeDict = foundTheme.try_as<ResourceDictionary>()) {
                            if (auto found = themeDict.TryLookup(resKey)) {
                                if (auto b = found.try_as<Brush>()) return b;
                            }
                        }
                    }
                }
                if (auto found = dict.TryLookup(resKey)) {
                    if (auto b = found.try_as<Brush>()) return b;
                }
                return nullptr;
            };
            auto resources = app.Resources();
            if (auto b = tryDict(resources)) return b;
            if (auto merged = resources.MergedDictionaries()) {
                for (auto const& dict : merged) {
                    if (auto b = tryDict(dict)) return b;
                }
            }
        }
    } catch (...) {}
    return SolidColorBrush(theme == ElementTheme::Dark ? darkFallback : lightFallback);
}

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

// desktop_ipc.h reports failures as `false` plus a message.  Only messages that
// prove the request never reached / was never executed by the resident server
// are transport failures; everything else is an application (server) error.
static bool desktop_ipc_transport_failure(std::wstring const& error) {
    if (error.empty()) return true;
    constexpr wchar_t const* transport[] = {
        L"IPC request ",
        L"IPC response ",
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
        if (error.starts_with(prefix)) return true;
    }
    return false;
}

// The resident IPC server runs with a sanitized environment: desktop-managed
// storage credentials (CLOUDSYNC_UI_STORAGE_*), RESTIC_PASSWORD, CLOUDSYNC_TOKEN,
// provider token variables and the FTPS CA override are only ever injected into
// dedicated CLI children.  A storage config that references any of them must
// keep using the CLI child; everything else can be answered over IPC.
static bool storage_config_ipc_safe(std::wstring const& path) {
    if (path.empty()) return false;
    try {
        using winrt::Windows::Data::Json::JsonValueType;
        auto cfg = read_storage_json(fs::path(path));
        std::wstring backend;
        if (cfg.HasKey(L"backend") && cfg.GetNamedValue(L"backend").ValueType() == JsonValueType::String)
            backend = std::wstring(cfg.GetNamedString(L"backend"));
        if (backend == L"ftps" && cfg.HasKey(L"options")) {
            auto optionsValue = cfg.GetNamedValue(L"options");
            if (optionsValue.ValueType() != JsonValueType::Object) return false;
            auto options = cfg.GetNamedObject(L"options");
            if (options.HasKey(L"tls_ca_file")) {
                auto ca = options.GetNamedValue(L"tls_ca_file");
                if (ca.ValueType() != JsonValueType::String || !ca.GetString().empty()) return false;
            }
        }
        if (!cfg.HasKey(L"credentials")) return true;
        auto credentialsValue = cfg.GetNamedValue(L"credentials");
        if (credentialsValue.ValueType() == JsonValueType::Null) return true;
        if (credentialsValue.ValueType() != JsonValueType::Object) return false;
        constexpr wchar_t const* injectedPrefixes[] = {
            L"CLOUDSYNC_UI_STORAGE_", L"CLOUDSYNC_ONEDRIVE_", L"CLOUDSYNC_DRIVE_",
            L"CLOUDSYNC_TOKEN", L"RESTIC_PASSWORD", L"CLOUDSYNC_WPS_STORAGE",
            L"CLOUDSYNC_WPS_THUMBNAIL_POLICY", L"CLOUDSYNC_MANAGED_MASTER",
            L"CLOUDSYNC_WPS_CANDIDATE_", L"AWS_SECRET_ACCESS_KEY", L"AWS_SESSION_TOKEN",
        };
        for (auto const& entry : cfg.GetNamedObject(L"credentials")) {
            auto value = entry.Value();
            if (value.ValueType() == JsonValueType::Null) continue;
            if (value.ValueType() != JsonValueType::String) return false;
            std::wstring name(value.GetString());
            for (auto prefix : injectedPrefixes) {
                if (_wcsnicmp(name.c_str(), prefix, wcslen(prefix)) == 0) return false;
            }
        }
        return true;
    } catch (...) {
        return false;
    }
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
    HandleGuard reader, writer, nulErr;
    if (!CreatePipe(&reader.value, &writer.value, &sa, 0)) {
        throw std::runtime_error("quota-command");
    }
    SetHandleInformation(reader.value, HANDLE_FLAG_INHERIT, 0);
    // Keep stderr separate from stdout so Rust `Error: ...` messages never
    // corrupt or displace the structured JSON report printed on stdout.
    HANDLE hNulErr = CreateFileW(
        L"NUL",
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        &sa,
        OPEN_EXISTING,
        0,
        nullptr);
    if (hNulErr != INVALID_HANDLE_VALUE) {
        nulErr.value = hNulErr;
    }

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = writer.value;
    si.hStdError = nulErr.value ? nulErr.value : writer.value;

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
    if (nulErr.value) {
        CloseHandle(nulErr.value);
        nulErr.value = nullptr;
    }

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
    if (truncated) {
        throw std::runtime_error("quota-command");
    }
    if (exitCode != 0) {
        // Preserve structured JSON error reports emitted on stdout even when
        // cloudsync.exe exits non-zero (e.g. wps-auth, quota-timeout).
        auto jsonLine = dual_capacity_extract_json_line(out);
        if (!jsonLine.empty() && jsonLine.front() == '{') {
            return jsonLine;
        }
        throw std::runtime_error(out.empty() ? "quota-command" : out);
    }
    return out;
}

dual_capacity::DualCapacityScope capture_dual_capacity_scope() const {
    dual_capacity::DualCapacityScope scope{};
    const bool hasChild = (child != nullptr);
    scope.mode = hasChild && connectedWorkspaceMode >= 0 ? connectedWorkspaceMode : mode();
    scope.connected = hasChild && capacityConnectionConfirmed;
    scope.connecting = hasChild && !capacityConnectionConfirmed;

    // Local workspace root and state directory are resolved independently of remote connection state.
    if (hasChild && !activeRoot.empty()) {
        scope.workspace_root = activeRoot.wstring();
    } else if (root) {
        scope.workspace_root = trim_copy(std::wstring(root.Text()));
    }
    if (hasChild && !activeState.empty()) {
        scope.state_dir = activeState.wstring();
    } else if (state) {
        scope.state_dir = trim_copy(std::wstring(state.Text()));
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
            // Cache backend lookup by (path, size, mtime) to avoid 4 Hz UI-thread JSON reads.
            WIN32_FILE_ATTRIBUTE_DATA attrs{};
            if (GetFileAttributesExW(scope.storage_config.c_str(), GetFileExInfoStandard, &attrs) &&
                !(attrs.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                const uint64_t sz = (uint64_t(attrs.nFileSizeHigh) << 32) | attrs.nFileSizeLow;
                const uint64_t wt = (uint64_t(attrs.ftLastWriteTime.dwHighDateTime) << 32) |
                                    attrs.ftLastWriteTime.dwLowDateTime;
                if (dualCapacityBackendCache.path == scope.storage_config &&
                    dualCapacityBackendCache.size == sz &&
                    dualCapacityBackendCache.writeTime == wt) {
                    scope.remote_backend = dualCapacityBackendCache.backend;
                } else {
                    std::wstring parsedBackend;
                    try {
                        auto json = read_storage_json(fs::path(scope.storage_config));
                        parsedBackend = std::wstring(json.GetNamedString(L"backend"));
                    } catch (...) {
                    }
                    dualCapacityBackendCache = DualCapacityBackendCache{
                        scope.storage_config, sz, wt, parsedBackend};
                    scope.remote_backend = std::move(parsedBackend);
                }
            } else if (dualCapacityBackendCache.path == scope.storage_config) {
                dualCapacityBackendCache = DualCapacityBackendCache{};
            }
        }
    }
    return scope;
}

UIElement make_dual_capacity_view(DualCapacityView& view, bool compact, bool sidebarView = false) {
    view.compact = compact;
    view.sidebarView = sidebarView;

    const bool traySurface = (compact && !sidebarView);
    const ElementTheme initialTheme = traySurface ? panel_theme() : settings_theme();
    const bool zh = ui::chinese();

    auto cardBg = dual_capacity_theme_brush(
        L"CardBackgroundFillColorDefaultBrush", initialTheme,
        {14, 255, 255, 255}, {180, 255, 255, 255});
    auto subtleBg = dual_capacity_theme_brush(
        L"SubtleFillColorSecondaryBrush", initialTheme,
        {15, 255, 255, 255}, {10, 0, 0, 0});
    auto cardStroke = dual_capacity_theme_brush(
        L"CardStrokeColorDefaultBrush", initialTheme,
        {26, 255, 255, 255}, {18, 0, 0, 0});
    auto dividerBrush = dual_capacity_theme_brush(
        L"DividerStrokeColorDefaultBrush", initialTheme,
        {22, 255, 255, 255}, {16, 0, 0, 0});
    auto accentFill = dual_capacity_theme_brush(
        L"AccentFillColorDefaultBrush", initialTheme,
        {255, 96, 205, 255}, {255, 0, 103, 192});
    auto secondaryText = dual_capacity_theme_brush(
        L"TextFillColorSecondaryBrush", initialTheme,
        {255, 196, 196, 196}, {255, 96, 96, 96});

    // Tray Sync Popup: ultra-compact 1-line remote cloud quota pill (NO local disk!).
    // Collapses completely when no remote cloud quota is available so Recent Activity
    // owns the main vertical body of the popup.
    if (traySurface) {
        view.divider = nullptr;
        view.detailsExpander = nullptr;
        view.status = nullptr;
        view.local = DualCapacitySlotControls{};
        view.remote = DualCapacitySlotControls{};

        auto strip = Border();
        strip.CornerRadius({6, 6, 6, 6});
        strip.BorderThickness({0, 0, 0, 0});
        strip.Background(subtleBg);
        strip.Padding(Thickness{8, 3, 6, 3});
        strip.MinHeight(26);
        strip.Visibility(Visibility::Collapsed);
        Automation::AutomationProperties::SetAutomationId(strip, dual_capacity::automation_ids::card);
        view.card = strip;

        auto row = Grid();
        row.ColumnSpacing(6);
        col_def(row, GridUnitType::Auto);
        col_def(row, GridUnitType::Star);
        col_def(row, GridUnitType::Auto);
        col_def(row, GridUnitType::Auto);

        view.remote.icon = glyph(L"\uE753", 12);
        view.remote.icon.VerticalAlignment(VerticalAlignment::Center);
        view.remote.icon.Foreground(accentFill);
        Automation::AutomationProperties::SetAutomationId(view.remote.icon, dual_capacity::automation_ids::remote_icon);
        row.Children().Append(view.remote.icon);

        view.remote.summary = raw_text(L"", 11.5, false);
        view.remote.summary.Foreground(secondaryText);
        view.remote.summary.VerticalAlignment(VerticalAlignment::Center);
        ellipsis(view.remote.summary);
        Grid::SetColumn(view.remote.summary, 1);
        Automation::AutomationProperties::SetAutomationId(
            view.remote.summary, dual_capacity::automation_ids::summary_panel);
        row.Children().Append(view.remote.summary);
        view.headerTitle = view.remote.summary;

        view.progress = ProgressRing();
        view.progress.Width(12);
        view.progress.Height(12);
        view.progress.IsActive(false);
        view.progress.Visibility(Visibility::Collapsed);
        view.progress.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(view.progress, 2);
        row.Children().Append(view.progress);

        view.refreshIcon = glyph(L"\uE72C", 11);
        view.refreshIcon.Foreground(secondaryText);

        view.refresh = Button();
        view.refresh.Content(view.refreshIcon);
        view.refresh.Width(20);
        view.refresh.Height(20);
        view.refresh.MinWidth(20);
        view.refresh.MinHeight(20);
        view.refresh.Padding(Thickness{0, 0, 0, 0});
        view.refresh.BorderThickness(Thickness{0, 0, 0, 0});
        view.refresh.Background(brush(0, 0, 0, 0));
        view.refresh.CornerRadius({4, 4, 4, 4});
        view.refresh.VerticalAlignment(VerticalAlignment::Center);
        view.refresh.HorizontalContentAlignment(HorizontalAlignment::Center);
        view.refresh.VerticalContentAlignment(VerticalAlignment::Center);
        auto refreshLabel = ui::htr(L"Refresh storage usage");
        Automation::AutomationProperties::SetName(view.refresh, refreshLabel);
        ToolTipService::SetToolTip(view.refresh, box_value(refreshLabel));
        Grid::SetColumn(view.refresh, 3);
        Automation::AutomationProperties::SetAutomationId(
            view.refresh, dual_capacity::automation_ids::refresh_panel);
        view.refresh.Click([weak = get_weak()](auto&&, auto&&) {
            if (auto self = weak.get(); self && !self->quitting) {
                self->refresh_dual_capacity(true, true, false);
            }
        });
        row.Children().Append(view.refresh);

        strip.Child(row);
        strip.ActualThemeChanged([weak = get_weak()](FrameworkElement const&, auto&&) {
            if (auto self = weak.get(); self && !self->quitting) {
                self->apply_dual_capacity();
            }
        });
        return strip;
    }

    // Settings sidebar: full Windows 11 WinUI 3 Fluent dual-slot card (Remote + Local Disk).
    auto outer = Border();
    outer.CornerRadius({8, 8, 8, 8});
    outer.BorderThickness({1, 1, 1, 1});
    outer.BorderBrush(cardStroke);
    outer.Background(cardBg);
    outer.Padding(compact ? Thickness{10, 8, 10, 8} : Thickness{12, 10, 12, 10});
    Automation::AutomationProperties::SetAutomationId(outer, dual_capacity::automation_ids::card);
    view.card = outer;

    auto content = StackPanel();
    content.Spacing(compact ? 6 : 8);

    // Compact card header: title + loading ring + ghost 24x24 refresh button.
    auto header = Grid();
    header.ColumnSpacing(6);
    col_def(header, GridUnitType::Star);
    col_def(header, GridUnitType::Auto);
    col_def(header, GridUnitType::Auto);

    view.headerTitle = raw_text(hstring(zh ? L"存储空间" : L"Storage"), compact ? 12 : 13, true);
    view.headerTitle.VerticalAlignment(VerticalAlignment::Center);
    ellipsis(view.headerTitle);
    Automation::AutomationProperties::SetAutomationId(
        view.headerTitle,
        hstring((compact && !sidebarView)
            ? dual_capacity::automation_ids::summary_panel
            : dual_capacity::automation_ids::summary_sidebar));
    header.Children().Append(view.headerTitle);

    view.progress = ProgressRing();
    view.progress.Width(compact ? 12 : 14);
    view.progress.Height(compact ? 12 : 14);
    view.progress.IsActive(false);
    view.progress.Visibility(Visibility::Collapsed);
    view.progress.VerticalAlignment(VerticalAlignment::Center);
    Grid::SetColumn(view.progress, 1);
    header.Children().Append(view.progress);

    view.refreshIcon = glyph(L"\uE72C", 12);
    view.refreshIcon.Foreground(secondaryText);

    view.refresh = Button();
    view.refresh.Content(view.refreshIcon);
    view.refresh.Width(24);
    view.refresh.Height(24);
    view.refresh.MinWidth(24);
    view.refresh.MinHeight(24);
    view.refresh.Padding(Thickness{0, 0, 0, 0});
    view.refresh.BorderThickness(Thickness{0, 0, 0, 0});
    view.refresh.Background(brush(0, 0, 0, 0));
    view.refresh.CornerRadius({4, 4, 4, 4});
    view.refresh.VerticalAlignment(VerticalAlignment::Center);
    view.refresh.HorizontalContentAlignment(HorizontalAlignment::Center);
    view.refresh.VerticalContentAlignment(VerticalAlignment::Center);
    auto refreshLabel = ui::htr(L"Refresh storage usage");
    Automation::AutomationProperties::SetName(view.refresh, refreshLabel);
    ToolTipService::SetToolTip(view.refresh, box_value(refreshLabel));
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
                        wchar_t const* percentId,
                        wchar_t const* summaryId,
                        wchar_t const* barId,
                        wchar_t const* metaId) {
        slot.container = StackPanel();
        slot.container.Spacing(0);
        Automation::AutomationProperties::SetAutomationId(slot.container, rowId);

        // Header row Grid(Auto, Star, Auto): 12px icon + concise title + right-aligned percentage.
        auto top = Grid();
        top.ColumnSpacing(6);
        col_def(top, GridUnitType::Auto);
        col_def(top, GridUnitType::Star);
        col_def(top, GridUnitType::Auto);

        slot.icon = glyph(iconGlyph, 12);
        slot.icon.VerticalAlignment(VerticalAlignment::Center);
        slot.icon.Foreground(accentFill);
        Automation::AutomationProperties::SetAutomationId(slot.icon, iconId);
        top.Children().Append(slot.icon);

        slot.title = raw_text(L"", 12, true);
        slot.title.VerticalAlignment(VerticalAlignment::Center);
        ellipsis(slot.title);
        Grid::SetColumn(slot.title, 1);
        Automation::AutomationProperties::SetAutomationId(slot.title, titleId);
        top.Children().Append(slot.title);

        slot.percent = raw_text(L"", 11, false);
        slot.percent.VerticalAlignment(VerticalAlignment::Center);
        slot.percent.HorizontalAlignment(HorizontalAlignment::Right);
        slot.percent.Foreground(secondaryText);
        slot.percent.Visibility(Visibility::Collapsed);
        ellipsis(slot.percent);
        Grid::SetColumn(slot.percent, 2);
        Automation::AutomationProperties::SetAutomationId(slot.percent, percentId);
        top.Children().Append(slot.percent);
        slot.container.Children().Append(top);

        // Slim Fluent ProgressBar (4px tall, 2px radius).
        slot.bar = ProgressBar();
        slot.bar.Minimum(0);
        slot.bar.Maximum(100);
        slot.bar.Value(0);
        slot.bar.Height(4);
        slot.bar.MinHeight(4);
        slot.bar.CornerRadius({2, 2, 2, 2});
        slot.bar.Foreground(accentFill);
        slot.bar.Visibility(Visibility::Collapsed);
        slot.bar.Margin(Thickness{0, 4, 0, 3});
        Automation::AutomationProperties::SetAutomationId(slot.bar, barId);
        slot.container.Children().Append(slot.bar);

        // Clean single-line metrics (11pt subdued, ellipsis).
        slot.summary = raw_text(L"", 11, false);
        slot.summary.Foreground(secondaryText);
        slot.summary.Margin(Thickness{0, 2, 0, 0});
        ellipsis(slot.summary);
        Automation::AutomationProperties::SetAutomationId(slot.summary, summaryId);
        slot.container.Children().Append(slot.summary);

        slot.inlineMeta = raw_text(L"", 11, false);
        slot.inlineMeta.Foreground(secondaryText);
        slot.inlineMeta.Margin(Thickness{0, 1, 0, 0});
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
        dual_capacity::automation_ids::remote_percent,
        dual_capacity::automation_ids::remote_summary,
        dual_capacity::automation_ids::remote_bar,
        dual_capacity::automation_ids::remote_meta);

    // Subtle theme-adaptive divider between Remote and Local rows.
    view.divider = Border();
    view.divider.Height(1);
    view.divider.Background(dividerBrush);
    view.divider.Margin(Thickness{0, 2, 0, 2});
    content.Children().Append(view.divider);

    // Row 2: Local Disk (HardDrive glyph U+EDA2).
    makeSlot(
        view.local,
        L"\uEDA2",
        dual_capacity::automation_ids::local_row,
        dual_capacity::automation_ids::local_icon,
        dual_capacity::automation_ids::local_title,
        dual_capacity::automation_ids::local_percent,
        dual_capacity::automation_ids::local_summary,
        dual_capacity::automation_ids::local_bar,
        dual_capacity::automation_ids::local_workspace);

    // Collapsible details section (sidebar keeps legacy `SettingsStorageDetails` Expander).
    auto detailHost = sidebarView ? StackPanel() : content;
    if (sidebarView) detailHost.Spacing(3);

    auto makeDetailBlock = [&](wchar_t const* id) {
        auto tb = raw_text(L"", 11, false);
        tb.Foreground(secondaryText);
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

    view.status = raw_text(L"", 11, false);
    view.status.Foreground(secondaryText);
    view.status.TextWrapping(TextWrapping::Wrap);
    view.status.Visibility(Visibility::Collapsed);
    Automation::AutomationProperties::SetAutomationId(view.status, dual_capacity::automation_ids::status_text);
    Automation::AutomationProperties::SetLiveSetting(view.status, Automation::Peers::AutomationLiveSetting::Polite);
    detailHost.Children().Append(view.status);

    if (sidebarView) {
        auto more = Expander();
        auto expHeader = TextBlock();
        expHeader.Text(ui::htr(L"Storage details"));
        expHeader.FontSize(11);
        expHeader.Foreground(secondaryText);
        expHeader.TextWrapping(TextWrapping::Wrap);
        expHeader.TextTrimming(TextTrimming::None);
        more.Header(expHeader);
        view.expHeader = expHeader;
        more.HorizontalAlignment(HorizontalAlignment::Stretch);
        more.HorizontalContentAlignment(HorizontalAlignment::Stretch);
        more.IsExpanded(false);
        more.BorderThickness(Thickness{0, 0, 0, 0});
        more.Background(brush(0, 0, 0, 0));
        more.Padding(Thickness{4, 4, 4, 4});
        more.Margin(Thickness{0, 2, 0, 0});
        Automation::AutomationProperties::SetAutomationId(more, dual_capacity::automation_ids::details_expander);
        Automation::AutomationProperties::SetName(more, ui::htr(L"Storage details"));
        ToolTipService::SetToolTip(more, box_value(ui::htr(L"Storage details")));
        more.Content(detailHost);
        view.detailsExpander = more;
        content.Children().Append(more);
    }

    outer.Child(content);
    outer.ActualThemeChanged([weak = get_weak()](FrameworkElement const&, auto&&) {
        if (auto self = weak.get(); self && !self->quitting) {
            self->apply_dual_capacity();
        }
    });
    return outer;
}

static std::wstring dual_capacity_slot_heading(
    dual_capacity::DualCapacityScope const& /*scope*/,
    dual_capacity::SlotDisplayModel const& model,
    bool /*isRemote*/,
    bool /*zh*/) {
    return model.title;
}

void apply_dual_capacity_surface(DualCapacityView& v, ElementTheme theme) {
    const bool zh = ui::chinese();
    const bool traySurface = (v.compact && !v.sidebarView);

    auto subtleBg = dual_capacity_theme_brush(
        L"SubtleFillColorSecondaryBrush", theme,
        {15, 255, 255, 255}, {10, 0, 0, 0});
    auto cardBg = dual_capacity_theme_brush(
        L"CardBackgroundFillColorDefaultBrush", theme,
        {14, 255, 255, 255}, {180, 255, 255, 255});
    auto cardStroke = dual_capacity_theme_brush(
        L"CardStrokeColorDefaultBrush", theme,
        {26, 255, 255, 255}, {18, 0, 0, 0});
    auto dividerBrush = dual_capacity_theme_brush(
        L"DividerStrokeColorDefaultBrush", theme,
        {22, 255, 255, 255}, {16, 0, 0, 0});
    auto accentFill = dual_capacity_theme_brush(
        L"AccentFillColorDefaultBrush", theme,
        {255, 96, 205, 255}, {255, 0, 103, 192});
    auto cautionFill = dual_capacity_theme_brush(
        L"SystemFillColorCautionBrush", theme,
        {255, 252, 225, 0}, {255, 157, 93, 0});
    auto criticalFill = dual_capacity_theme_brush(
        L"SystemFillColorCriticalBrush", theme,
        {255, 255, 153, 164}, {255, 196, 43, 28});
    auto secondaryText = dual_capacity_theme_brush(
        L"TextFillColorSecondaryBrush", theme,
        {255, 196, 196, 196}, {255, 96, 96, 96});

    auto remoteDisplay = dual_capacity::format_remote_slot(dualCapacityScope, dualRemoteReport, dualRemoteBusy, zh);
    const bool canProbeRemote =
        dualCapacityScope.connected ||
        (!dualCapacityScope.connecting && dual_capacity::has_saved_remote_config(dualCapacityScope));
    const bool canRefreshRemote = canProbeRemote && !dualRemoteBusy;

    if (traySurface) {
        if (!v.card || !v.remote.summary || !v.remote.icon) return;
        auto isQuotaKind = [](dual_capacity::SlotPresentationKind kind) {
            return kind == dual_capacity::SlotPresentationKind::QuotaBar ||
                   kind == dual_capacity::SlotPresentationKind::UsedOnly ||
                   kind == dual_capacity::SlotPresentationKind::SftpVolume ||
                   kind == dual_capacity::SlotPresentationKind::TotalOnly;
        };
        const bool hasRemoteQuota = isQuotaKind(remoteDisplay.kind);
        const bool hasRemoteError = remoteDisplay.kind == dual_capacity::SlotPresentationKind::Error;

        if (!dualRemoteBusy && !hasRemoteQuota && !hasRemoteError) {
            v.card.Visibility(Visibility::Collapsed);
            if (v.progress) {
                v.progress.IsActive(false);
                v.progress.Visibility(Visibility::Collapsed);
            }
            if (v.refresh) v.refresh.IsEnabled(!quitting && canRefreshRemote);
            return;
        }

        v.card.Visibility(Visibility::Visible);
        v.card.Background(subtleBg);
        if (v.refreshIcon) v.refreshIcon.Foreground(secondaryText);

        auto shownDisplay = remoteDisplay;
        bool showingBusyFallback = false;
        if (dualRemoteBusy) {
            auto priorDisplay = dual_capacity::format_remote_slot(dualCapacityScope, dualRemoteReport, false, zh);
            if (isQuotaKind(priorDisplay.kind)) {
                shownDisplay = std::move(priorDisplay);
            } else {
                showingBusyFallback = true;
            }
        }

        std::wstring line;
        if (showingBusyFallback) {
            line = shownDisplay.title + L" \u00b7 " + (zh ? L"正在刷新云端空间…" : L"Refreshing cloud space…");
        } else {
            line = shownDisplay.title + L" \u00b7 " + shownDisplay.summary;
            if (shownDisplay.show_bar && !shownDisplay.percent_label.empty() && !shownDisplay.is_over_quota) {
                line += L" (" + shownDisplay.percent_label + L")";
            }
        }
        v.remote.summary.Text(hstring(line));

        if (!dualRemoteBusy && (shownDisplay.is_over_quota || shownDisplay.is_error)) {
            v.remote.icon.Foreground(criticalFill);
            v.remote.summary.Foreground(criticalFill);
        } else if (!dualRemoteBusy && shownDisplay.is_warning) {
            v.remote.icon.Foreground(cautionFill);
            v.remote.summary.Foreground(secondaryText);
        } else {
            v.remote.icon.Foreground(accentFill);
            v.remote.summary.Foreground(secondaryText);
        }

        auto tip = hstring(showingBusyFallback ? line : shownDisplay.tooltip);
        Automation::AutomationProperties::SetName(v.remote.summary, hstring(line));
        Automation::AutomationProperties::SetHelpText(v.remote.summary, tip);
        ToolTipService::SetToolTip(v.card, box_value(tip));
        ToolTipService::SetToolTip(v.remote.summary, box_value(tip));

        if (v.progress) {
            v.progress.IsActive(dualRemoteBusy);
            v.progress.Visibility(dualRemoteBusy ? Visibility::Visible : Visibility::Collapsed);
        }
        if (v.refresh) v.refresh.IsEnabled(!quitting && canRefreshRemote);
        return;
    }

    if (!v.card || !v.remote.title || !v.local.title) return;

    const bool hasLocalRoot = dual_capacity::valid_cli_arg_chars(dualCapacityScope.workspace_root);

    v.card.Background(cardBg);
    v.card.BorderBrush(cardStroke);
    if (v.divider) v.divider.Background(dividerBrush);
    if (v.refreshIcon) v.refreshIcon.Foreground(secondaryText);
    if (v.expHeader) v.expHeader.Foreground(secondaryText);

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

        // Right-aligned percentage on the row header when a progress bar is shown.
        if (ctrl.percent) {
            const bool showPct = model.show_bar && !model.percent_label.empty();
            ctrl.percent.Text(showPct ? hstring(model.percent_label) : hstring(L""));
            ctrl.percent.Visibility(showPct ? Visibility::Visible : Visibility::Collapsed);
            ctrl.percent.Foreground(
                model.is_over_quota ? criticalFill
                                    : (model.is_warning ? cautionFill : secondaryText));
        }

        // Icon and summary foreground strictly use theme-adaptive WinUI 3 semantic brushes.
        if (model.is_error || model.is_over_quota) {
            ctrl.icon.Foreground(criticalFill);
            ctrl.summary.Foreground(criticalFill);
        } else if (model.is_warning) {
            ctrl.icon.Foreground(cautionFill);
            ctrl.summary.Foreground(secondaryText);
        } else if (model.is_muted) {
            ctrl.icon.Foreground(secondaryText);
            ctrl.summary.Foreground(secondaryText);
        } else {
            ctrl.icon.Foreground(isRemote ? accentFill : secondaryText);
            ctrl.summary.Foreground(secondaryText);
        }

        // ProgressBar: strictly hidden when backend doesn't report total_bytes (no fake bar!).
        ctrl.bar.Visibility(model.show_bar ? Visibility::Visible : Visibility::Collapsed);
        ctrl.bar.Value(model.show_bar ? model.bar_percent : 0.0);
        ctrl.bar.Foreground(
            model.is_over_quota ? criticalFill
                                : (model.is_warning ? cautionFill : accentFill));
        Automation::AutomationProperties::SetName(ctrl.bar, hstring(heading));
        Automation::AutomationProperties::SetHelpText(ctrl.bar, hstring(model.summary));

        // Inline meta (e.g., local workspace footprint or remote over-quota/scope badge).
        ctrl.inlineMeta.Text(hstring(model.inline_meta));
        ctrl.inlineMeta.Visibility(!model.inline_meta.empty() ? Visibility::Visible : Visibility::Collapsed);
        ctrl.inlineMeta.Foreground(model.is_over_quota ? criticalFill : secondaryText);

        // Full details shown inside SettingsStorageDetails expander (or full view), collapsed in compact tray.
        const bool showDetailRows = !traySurface;
        ctrl.detail.Text(hstring(model.detail));
        ctrl.detail.Visibility((showDetailRows && !model.detail.empty()) ? Visibility::Visible : Visibility::Collapsed);
        ctrl.detail.Foreground(model.is_error ? criticalFill : secondaryText);

        ctrl.source.Text(hstring(model.source_line));
        ctrl.source.Visibility((showDetailRows && !model.source_line.empty()) ? Visibility::Visible : Visibility::Collapsed);
        ctrl.source.Foreground(secondaryText);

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
    v.status.Foreground(secondaryText);

    if (v.detailsExpander) {
        const bool hasAnyDetail =
            (v.remote.detail && v.remote.detail.Visibility() == Visibility::Visible) ||
            (v.remote.source && v.remote.source.Visibility() == Visibility::Visible) ||
            (v.local.detail && v.local.detail.Visibility() == Visibility::Visible) ||
            (v.local.source && v.local.source.Visibility() == Visibility::Visible) ||
            (v.status && v.status.Visibility() == Visibility::Visible);
        v.detailsExpander.Visibility(hasAnyDetail ? Visibility::Visible : Visibility::Collapsed);
        if (!hasAnyDetail) v.detailsExpander.IsExpanded(false);
    }

    auto combinedTip = hstring(dual_capacity::build_combined_tooltip(remoteDisplay, localDisplay));
    if (v.headerTitle) {
        Automation::AutomationProperties::SetHelpText(v.headerTitle, combinedTip);
        ToolTipService::SetToolTip(v.headerTitle, box_value(combinedTip));
    }

    const bool anyLoading = dualRemoteBusy || dualLocalBusy;
    v.progress.IsActive(anyLoading);
    v.progress.Visibility(anyLoading ? Visibility::Visible : Visibility::Collapsed);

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

winrt::fire_and_forget refresh_dual_remote_async(bool announce = false, bool allowDisconnectedProbe = false) {
    if (dualRemoteBusy || quitting) co_return;
    auto weak = get_weak();
    winrt::apartment_context ui;

    auto scope = capture_dual_capacity_scope();
    dualCapacityScope = scope;

    const bool disconnectedProbe =
        (allowDisconnectedProbe || announce) && !scope.connected && !scope.connecting &&
        dual_capacity::has_saved_remote_config(scope);

    if (!disconnectedProbe && (!child || !scope.connected)) {
        dualRemoteReport = dual_capacity::SlotReport{};
        dualRemoteReport.state = (child && scope.connecting) ? L"connecting" : L"disconnected";
        nextDualRemotePoll = unix_time() + 30;
        apply_dual_capacity();
        co_return;
    }

    if (!disconnectedProbe) {
        if (auto phase = CapacityRequestFence::unavailable_child_phase(
                capacityConnectionConfirmed, WaitForSingleObject(child, 0))) {
            dualRemoteReport = dual_capacity::SlotReport{};
            dualRemoteReport.state = phase;
            nextDualRemotePoll = unix_time() + 30;
            apply_dual_capacity();
            co_return;
        }
    }

    // Reuse fresh SFTP volume snapshot observed by the live agent when available.
    if (!disconnectedProbe && scope.mode == 1 && scope.remote_backend == L"sftp" && !announce) {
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

    auto plan = dual_capacity::build_remote_query_plan(scope, /*require_connected=*/!disconnectedProbe);
    if (!plan.executable) {
        dualRemoteReport = dual_capacity::SlotReport{};
        dualRemoteReport.state = disconnectedProbe ? L"disconnected" : L"unsupported";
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
    std::wstring failureError;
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
                if (!disconnectedProbe && !scopeCopy.config.empty() && scopeCopy.config == plan.config_path && !scopeCopy.stable()) {
                    configPinOk = false;
                    failureCode = L"quota-config-invalid";
                }
            }
        }
        if (configPinOk) {
            // Channel B (OP_STORAGE_USAGE_V2) is strictly fail-closed: NEVER
            // fall back to spawning cloudsync.exe / reading stdout when IPC fails.
            // Only backends that explicitly require env-injected credentials not
            // present in the shared ipc-server (RESTIC_PASSWORD or unsafe
            // storage credential env refs) use the isolated credential child.
            bool ipcEligible = false;
            auto ipcKind = desktop_ipc::StorageUsageKind::Auto;
            std::wstring ipcStorage, ipcState, ipcServer;
            if (plan.kind == dual_capacity::RemoteQueryKind::ServerApi) {
                ipcEligible = true;
                ipcKind = desktop_ipc::StorageUsageKind::ServerApi;
                ipcServer = scope.server_url;
            } else if (plan.kind == dual_capacity::RemoteQueryKind::StorageConfig &&
                       !plan.pass_restic_password_env &&
                       storage_config_ipc_safe(plan.config_path)) {
                ipcEligible = true;
                ipcKind = desktop_ipc::StorageUsageKind::StorageConfig;
                ipcStorage = plan.config_path;
                if (plan.arguments.find(L" --state ") != std::wstring::npos) ipcState = scope.state_dir;
            }
            if (ipcEligible) {
                std::string json;
                std::wstring ipcError;
                std::wstring ipcSecret =
                    ipcKind == desktop_ipc::StorageUsageKind::ServerApi ? tokenSecret : std::wstring{};
                const bool ipcOk = desktop_ipc::storage_usage_v2_json(
                    ipcKind, {}, ipcStorage, ipcState, ipcServer, {}, std::move(ipcSecret),
                    json, ipcError, 45000);
                if (!ipcSecret.empty()) SecureZeroMemory(ipcSecret.data(), ipcSecret.size() * sizeof(wchar_t));
                if (ipcOk) {
                    parsed = parse_capacity(json);
                } else {
                    failureCode = desktop_ipc_transport_failure(ipcError)
                        ? L"ipc-unavailable"
                        : L"quota-command";
                    failureError = ipcError.empty()
                        ? (ui::chinese()
                            ? L"桌面 IPC 通道不可用，无法查询云端空间。"
                            : L"Desktop IPC is unavailable; cannot query cloud space.")
                        : std::move(ipcError);
                }
            } else {
                // Explicit secret-isolation boundary: env-injected credentials
                // (RESTIC_PASSWORD / CLOUDSYNC_UI_STORAGE_* / AWS_SECRET_ACCESS_KEY)
                // must not be persisted in the shared resident ipc-server.
                auto raw = dual_capacity_run_agent(
                    plan.arguments,
                    std::move(tokenSecret),
                    std::move(passwordSecret),
                    plan.config_path);
                parsed = parse_capacity(dual_capacity_extract_json_line(raw));
            }
        }
    } catch (std::exception const& ex) {
        std::string_view reason = ex.what();
        if (reason == "quota-timeout") {
            failureCode = L"quota-timeout";
        } else if (reason == "quota-auth-failed") {
            failureCode = L"quota-auth-failed";
        } else if (reason == "wps-auth") {
            failureCode = L"wps-auth";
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

    if (!disconnectedProbe && (!self->child || !self->capacityConnectionConfirmed)) {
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
        self->dualRemoteReport.error = failureError;
    } else {
        auto report = dual_capacity_from_info(parsed);
        if (report.backend.empty()) report.backend = plan.expected_backend;
        if (!dual_capacity::validate_slot_report(report)) {
            dual_capacity::SlotReport err{};
            err.state = L"error";
            err.backend = plan.expected_backend;
            err.detail = !report.detail.empty() ? report.detail : (!report.error.empty() ? report.error : L"quota-invalid");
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
    std::wstring failureError;

    co_await winrt::resume_background();
    try {
        // Channel B (OP_STORAGE_USAGE_V2 LocalRoot) is strictly fail-closed:
        // NEVER fall back to spawning cloudsync.exe / reading stdout on IPC failure.
        if (!plan.allow_ipc) {
            failureDetail = L"ipc-unavailable";
            failureError = ui::chinese()
                ? L"桌面 IPC 通道不可用，无法查询本地磁盘空间。"
                : L"Desktop IPC is unavailable; cannot query local disk space.";
        } else {
            std::string json;
            std::wstring ipcError;
            if (desktop_ipc::storage_usage_v2_json(
                    desktop_ipc::StorageUsageKind::LocalRoot, plan.workspace_root, {}, {}, {}, {}, {},
                    json, ipcError, 20000)) {
                parsed = parse_capacity(json);
            } else {
                failureDetail = desktop_ipc_transport_failure(ipcError)
                    ? L"ipc-unavailable"
                    : L"quota-command";
                failureError = ipcError.empty()
                    ? (ui::chinese()
                        ? L"桌面 IPC 通道不可用，无法查询本地磁盘空间。"
                        : L"Desktop IPC is unavailable; cannot query local disk space.")
                    : std::move(ipcError);
            }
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
        self->dualLocalReport.error = failureError;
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
    if (refreshRemote) refresh_dual_remote_async(announce, announce);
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
        refresh_dual_remote_async(false, false);
    } else if (visible && !dualCapacityScope.connected && !dualCapacityScope.connecting &&
               !dualRemoteBusy && dualRemoteReport.collected_at == 0 &&
               dualRemoteReport.state != L"error" && dualRemoteReport.state != L"unsupported" &&
               dual_capacity::has_saved_remote_config(dualCapacityScope) && now >= nextDualRemotePoll) {
        nextDualRemotePoll = now + 300;
        refresh_dual_remote_async(false, true);
    }
}
