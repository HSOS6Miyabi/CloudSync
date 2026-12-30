// Included inside struct App in windows/main.cpp right after conflict_pending_decision_ui.h.
// Standalone WinUI 3 Fluent dialog opened from Windows File Explorer right-click menu:
//   "解决同步冲突 / 待处理项…" (--shell-conflict-decision <path>, WM_COPYDATA 0x43534836)
//
// Capabilities:
// - Detects whether the selected file is a conflict copy (OneDrive / Google Drive /
//   WPS / generic .conflict-*) or has sibling conflict copies in the same folder.
// - Safe zero-data-loss actions right from Explorer:
//     * 保留本地/冲突副本（原文件安全归档到 .cloudsync-work）
//     * 保留云端/原文件（冲突副本安全归档到 .cloudsync-work）
//     * 复制出独立核对副本…（复制到同步目录之外并定位）
//     * 查看历史版本（Restic / WPS 365）
// - For WPS 365 workspaces, runs read-only `wps-pending-inspect --json` to show stuck
//   unconfirmed `wps_upload_revision` / `remote_namespace_intent_v1` / `local_replace_pending`
//   records and offers one-click cleanup & resume sync (`wps-pending-clear`).
// - Calls `shell-clear-warning` (best-effort) after resolving a conflict or clearing
//   pending records so Explorer immediately removes the warning icon.

static std::wstring quick_conflict_file_meta_line(fs::path const& p) {
    std::error_code ec;
    if (!fs::is_regular_file(p, ec) || ec) {
        return ui::chinese() ? L"不存在" : L"Missing";
    }
    const auto sz = fs::file_size(p, ec);
    std::wstring line = ec ? L"?" : conflict_decision_format_bytes(static_cast<std::uint64_t>(sz));
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (GetFileAttributesExW(p.c_str(), GetFileExInfoStandard, &fad)) {
        FILETIME localFt{};
        SYSTEMTIME st{};
        if (FileTimeToLocalFileTime(&fad.ftLastWriteTime, &localFt) &&
            FileTimeToSystemTime(&localFt, &st)) {
            wchar_t ts[64]{};
            swprintf_s(ts, L" · %04u-%02u-%02u %02u:%02u:%02u",
                       st.wYear, st.wMonth, st.wDay, st.wHour, st.wMinute, st.wSecond);
            line += ts;
        }
    }
    return line;
}

static bool quick_conflict_match_pair_name(
    std::wstring const& leaf,
    std::wstring& originalLeafOut,
    std::wstring& kindLabelOut) {
    auto checkMarker = [&](std::wstring_view marker, std::wstring_view label, bool allowTrailingExt) -> bool {
        const auto pos = leaf.rfind(marker);
        if (pos == std::wstring::npos || pos == 0) return false;
        const auto tailStart = pos + marker.size();
        const auto closePos = leaf.find(L')', tailStart);
        if (closePos == std::wstring::npos || closePos <= tailStart) return false;
        const auto after = std::wstring_view(leaf).substr(closePos + 1);
        if (!after.empty() && !(allowTrailingExt && after.front() == L'.' && after.size() >= 2 && after.find(L' ') == std::wstring_view::npos)) {
            return false;
        }
        originalLeafOut = leaf.substr(0, pos) + std::wstring(after);
        kindLabelOut = std::wstring(label);
        return !originalLeafOut.empty();
    };
    if (checkMarker(L" (OneDrive conflict ", L"OneDrive", false)) return true;
    if (checkMarker(L" (Google Drive conflict ", L"Google Drive", true)) return true;
    if (checkMarker(L" (Drive conflict ", L"Google Drive", true)) return true;
    if (checkMarker(L" (WPS conflict ", L"WPS 365", true)) return true;
    if (checkMarker(L" (conflict ", L"CloudSync", true)) return true;
    if (checkMarker(L" (冲突 ", L"CloudSync", true)) return true;
    return false;
}

struct QuickConflictPair {
    fs::path originalPath;
    fs::path conflictCopyPath;
    std::wstring label;
};

static std::vector<QuickConflictPair> quick_conflict_find_pairs_for_target(
    fs::path const& rootDir,
    fs::path const& targetPath) {
    std::vector<QuickConflictPair> out;
    std::error_code ec;
    if (targetPath.empty() || !fs::exists(targetPath, ec) || ec) return out;
    if (fs::is_directory(targetPath, ec) && !ec) {
        // Folder selected: scan direct children only for conflict copies.
        for (auto const& ent : fs::directory_iterator(targetPath, fs::directory_options::skip_permission_denied, ec)) {
            if (ec) break;
            if (!ent.is_regular_file(ec) || ec) { ec.clear(); continue; }
            auto leaf = ent.path().filename().wstring();
            std::wstring origLeaf, label;
            if (quick_conflict_match_pair_name(leaf, origLeaf, label)) {
                out.push_back({targetPath / origLeaf, ent.path(), label});
                if (out.size() >= 32) break;
            }
        }
        return out;
    }
    auto parent = targetPath.parent_path();
    auto leaf = targetPath.filename().wstring();
    std::wstring origLeaf, label;
    if (quick_conflict_match_pair_name(leaf, origLeaf, label)) {
        out.push_back({parent / origLeaf, targetPath, label});
        return out;
    }
    // Selected file might be the original file; scan sibling files for matching conflict copies.
    if (!parent.empty() && fs::is_directory(parent, ec) && !ec) {
        for (auto const& ent : fs::directory_iterator(parent, fs::directory_options::skip_permission_denied, ec)) {
            if (ec) break;
            if (!ent.is_regular_file(ec) || ec) { ec.clear(); continue; }
            auto sibLeaf = ent.path().filename().wstring();
            std::wstring sibOrig, sibLabel;
            if (quick_conflict_match_pair_name(sibLeaf, sibOrig, sibLabel) &&
                _wcsicmp(sibOrig.c_str(), leaf.c_str()) == 0) {
                out.push_back({targetPath, ent.path(), sibLabel});
                if (out.size() >= 16) break;
            }
        }
    }
    (void)rootDir;
    return out;
}

static void quick_conflict_clear_warning_best_effort(fs::path const& filePath) {
    if (filePath.empty()) return;
    try {
        (void)conflict_decision_invoke_isolated_cli(
            L"shell-clear-warning --path " + quote(filePath.wstring()),
            15000);
    } catch (...) {}
}

winrt::fire_and_forget open_quick_conflict_decision_window(std::wstring targetPath) {
    if (quitting || rebuilding) co_return;
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (quickConflictWindow) {
        try { quickConflictWindow.Close(); } catch (...) {}
        quickConflictWindow = nullptr;
    }
    using Windows::UI::Color;

    auto [resolvedRoot, resolvedState] = conflict_decision_resolve_workspace_paths();
    const int currentMode = child ? connectedWorkspaceMode : mode();
    auto itemName = fs::path(targetPath).filename().wstring();
    if (itemName.empty()) itemName = targetPath;

    Window win;
    win.Title(hstring((ui::chinese() ? L"解决同步冲突 / 待处理项 — " : L"Resolve sync conflict / pending — ") + itemName));
    try { win.SystemBackdrop(MicaBackdrop()); } catch (...) {}
    center_standalone_window(win, 580, 520);
    apply_window_icon(win);
    auto rootTheme = settings ? settings_theme() : ElementTheme::Light;

    auto rootGrid = Grid();
    rootGrid.Padding({22, 18, 22, 18});
    rootGrid.RowSpacing(12);
    rootGrid.RequestedTheme(rootTheme);
    row_def(rootGrid, GridUnitType::Auto);
    row_def(rootGrid, GridUnitType::Auto);
    row_def(rootGrid, GridUnitType::Star);
    row_def(rootGrid, GridUnitType::Auto);

    auto headerGrid = Grid();
    headerGrid.ColumnSpacing(12);
    col_def(headerGrid, GridUnitType::Auto);
    col_def(headerGrid, GridUnitType::Star);
    auto iconBox = Border();
    iconBox.Width(42);
    iconBox.Height(42);
    iconBox.CornerRadius({10, 10, 10, 10});
    iconBox.Background(SolidColorBrush(Color{35, 227, 148, 0}));
    auto glyph = Controls::FontIcon();
    glyph.Glyph(L"\uE7BA");
    glyph.FontSize(20);
    glyph.Foreground(warning_brush(rootTheme));
    glyph.HorizontalAlignment(HorizontalAlignment::Center);
    glyph.VerticalAlignment(VerticalAlignment::Center);
    iconBox.Child(glyph);
    Grid::SetColumn(iconBox, 0);
    headerGrid.Children().Append(iconBox);

    auto meta = StackPanel();
    meta.Spacing(2);
    meta.VerticalAlignment(VerticalAlignment::Center);
    auto titleTxt = raw_text(hstring(itemName), 16, true);
    titleTxt.TextTrimming(TextTrimming::CharacterEllipsis);
    auto pathTxt = raw_subdued(hstring(targetPath), 12);
    pathTxt.TextTrimming(TextTrimming::CharacterEllipsis);
    auto summaryTxt = raw_subdued(hstring(ui::chinese() ? L"正在检查冲突副本与待处理记录…" : L"Inspecting conflict copies and pending items…"), 12);
    meta.Children().Append(titleTxt);
    meta.Children().Append(pathTxt);
    meta.Children().Append(summaryTxt);
    Grid::SetColumn(meta, 1);
    headerGrid.Children().Append(meta);

    auto headerCard = Border();
    headerCard.Padding({14, 12, 14, 12});
    headerCard.CornerRadius({10, 10, 10, 10});
    headerCard.Background(SolidColorBrush(rootTheme == ElementTheme::Dark ? Color{255, 39, 39, 42} : Color{255, 255, 255, 255}));
    headerCard.BorderBrush(SolidColorBrush(rootTheme == ElementTheme::Dark ? Color{60, 255, 255, 255} : Color{30, 0, 0, 0}));
    headerCard.BorderThickness({1, 1, 1, 1});
    headerCard.Child(headerGrid);
    Grid::SetRow(headerCard, 0);
    rootGrid.Children().Append(headerCard);

    auto noticeBar = InfoBar();
    noticeBar.IsClosable(true);
    noticeBar.IsOpen(false);
    Grid::SetRow(noticeBar, 1);
    rootGrid.Children().Append(noticeBar);

    auto bodyPanel = StackPanel();
    bodyPanel.Spacing(12);
    auto bodyScroll = ScrollViewer();
    bodyScroll.Content(bodyPanel);
    Grid::SetRow(bodyScroll, 2);
    rootGrid.Children().Append(bodyScroll);

    auto footer = Grid();
    footer.ColumnSpacing(8);
    col_def(footer, GridUnitType::Auto);
    col_def(footer, GridUnitType::Star);
    col_def(footer, GridUnitType::Auto);
    auto fullBtn = Button();
    fullBtn.Content(box_value(hstring(ui::chinese() ? L"打开完整冲突与待处理面板" : L"Open full conflict panel")));
    Grid::SetColumn(fullBtn, 0);
    footer.Children().Append(fullBtn);
    auto closeBtn = Button();
    closeBtn.Content(box_value(hstring(ui::chinese() ? L"关闭" : L"Close")));
    Grid::SetColumn(closeBtn, 2);
    footer.Children().Append(closeBtn);
    Grid::SetRow(footer, 3);
    rootGrid.Children().Append(footer);

    win.Content(rootGrid);
    quickConflictWindow = win;
    apply_title_theme(win, rootTheme);
    win.Closed([weak = get_weak(), win](auto&&, auto&&) {
        if (auto self = weak.get(); self && self->quickConflictWindow == win) self->quickConflictWindow = nullptr;
    });
    closeBtn.Click([win](auto&&, auto&&) { try { win.Close(); } catch (...) {} });
    fullBtn.Click([weak = get_weak(), win](auto&&, auto&&) {
        if (auto self = weak.get()) {
            try { win.Close(); } catch (...) {}
            self->show_settings(0);
        }
    });
    win.Activate();
    SetForegroundWindow(hwnd(win));

    std::vector<QuickConflictPair> pairs;
    std::vector<WpsPendingSummaryItem> pendingItems;
    bool pendingHasClearable = false;
    bool pendingHasLocalReplace = false;
    std::string pendingInspectRaw;
    bool pendingInspectOk = false;

    co_await winrt::resume_background();
    pairs = quick_conflict_find_pairs_for_target(resolvedRoot, fs::path(targetPath));
    if (currentMode == 3 && !resolvedRoot.empty() && !resolvedState.empty()) {
        auto argsOpt = conflict_pending_decision_route::build_wps_inspect_args(L"", L"");
        (void)argsOpt;
        auto exec = conflict_decision_invoke_isolated_cli(
            L"wps-pending-inspect --root " + quote(resolvedRoot.wstring()) +
            L" --state " + quote(resolvedState.wstring()) + L" --json",
            30000);
        pendingInspectOk = exec.ok;
        pendingInspectRaw = std::move(exec.rawStdout);
    }
    co_await ui;

    if (quitting || quickConflictWindow != win) co_return;
    if (pendingInspectOk && !pendingInspectRaw.empty()) {
        conflict_decision_parse_wps_pending_json(
            pendingInspectRaw, pendingItems, pendingHasClearable, pendingHasLocalReplace);
    }

    auto makeSectionCard = [&](StackPanel const& content) {
        auto b = Border();
        b.Padding({14, 12, 14, 12});
        b.CornerRadius({10, 10, 10, 10});
        b.Background(SolidColorBrush(rootTheme == ElementTheme::Dark ? Color{255, 39, 39, 42} : Color{255, 255, 255, 255}));
        b.BorderBrush(SolidColorBrush(rootTheme == ElementTheme::Dark ? Color{60, 255, 255, 255} : Color{30, 0, 0, 0}));
        b.BorderThickness({1, 1, 1, 1});
        b.Child(content);
        return b;
    };

    if (pairs.empty() && pendingItems.empty()) {
        summaryTxt.Text(hstring(ui::chinese() ? L"未发现冲突副本或待确认记录" : L"No conflict copies or pending items found"));
        auto emptyPanel = StackPanel();
        emptyPanel.Spacing(8);
        emptyPanel.Children().Append(raw_text(hstring(ui::chinese()
            ? L"该文件当前没有检测到冲突副本，也没有卡住的 WPS 待确认记录。"
            : L"No conflict copies or stuck WPS pending records were detected for this item."), 13));
        auto clearBtn = Button();
        clearBtn.Content(box_value(hstring(ui::chinese() ? L"清除资源管理器警告标记" : L"Clear Explorer warning icon")));
        clearBtn.Click([lifetime, ui, win, targetPath, noticeBar](auto&&, auto&&) mutable -> winrt::fire_and_forget {
            co_await winrt::resume_background();
            quick_conflict_clear_warning_best_effort(fs::path(targetPath));
            co_await ui;
            if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
            noticeBar.Severity(InfoBarSeverity::Success);
            noticeBar.Message(hstring(ui::chinese() ? L"已请求清除资源管理器警告标记。" : L"Requested clearing Explorer warning icon."));
            noticeBar.IsOpen(true);
        });
        emptyPanel.Children().Append(clearBtn);
        bodyPanel.Children().Append(makeSectionCard(emptyPanel));
        co_return;
    }

    std::wstring sum = ui::chinese()
        ? (L"发现 " + std::to_wstring(pairs.size()) + L" 组文件冲突，" + std::to_wstring(pendingItems.size()) + L" 条 WPS 待确认记录。")
        : (L"Found " + std::to_wstring(pairs.size()) + L" conflict pair(s), " + std::to_wstring(pendingItems.size()) + L" pending record(s).");
    summaryTxt.Text(hstring(sum));

    for (auto const& pair : pairs) {
        auto cardBody = StackPanel();
        cardBody.Spacing(8);
        auto hdr = raw_text(hstring((ui::chinese() ? L"文件冲突 · " : L"File conflict · ") + pair.label), 14, true);
        cardBody.Children().Append(hdr);

        auto origInfo = raw_text(hstring((ui::chinese() ? L"原文件/云端：" : L"Original/Cloud: ") +
            pair.originalPath.filename().wstring() + L" (" + quick_conflict_file_meta_line(pair.originalPath) + L")"), 12);
        origInfo.TextWrapping(TextWrapping::Wrap);
        origInfo.IsTextSelectionEnabled(true);
        cardBody.Children().Append(origInfo);

        auto confInfo = raw_text(hstring((ui::chinese() ? L"冲突副本：" : L"Conflict copy: ") +
            pair.conflictCopyPath.filename().wstring() + L" (" + quick_conflict_file_meta_line(pair.conflictCopyPath) + L")"), 12);
        confInfo.TextWrapping(TextWrapping::Wrap);
        confInfo.IsTextSelectionEnabled(true);
        cardBody.Children().Append(confInfo);

        auto actions = StackPanel();
        actions.Orientation(Orientation::Horizontal);
        actions.Spacing(8);

        auto keepLocalBtn = Button();
        keepLocalBtn.Content(box_value(hstring(ui::chinese() ? L"保留冲突副本" : L"Keep conflict copy")));
        apply_accent_button(keepLocalBtn);
        auto keepCloudBtn = Button();
        keepCloudBtn.Content(box_value(hstring(ui::chinese() ? L"保留原文件" : L"Keep original")));
        auto copyOutBtn = Button();
        copyOutBtn.Content(box_value(hstring(ui::chinese() ? L"复制核对…" : L"Copy out…")));

        actions.Children().Append(keepLocalBtn);
        actions.Children().Append(keepCloudBtn);
        actions.Children().Append(copyOutBtn);
        if (currentMode == 2 || currentMode == 3) {
            auto histBtn = Button();
            histBtn.Content(box_value(hstring(ui::chinese() ? L"历史版本" : L"History")));
            histBtn.Click([lifetime, win, origPath = pair.originalPath.wstring()](auto&&, auto&&) {
                try { win.Close(); } catch (...) {}
                lifetime->show_history(origPath);
            });
            actions.Children().Append(histBtn);
        }
        cardBody.Children().Append(actions);
        auto section = makeSectionCard(cardBody);
        bodyPanel.Children().Append(section);

        auto runPairAction = [lifetime, ui, win, resolvedRoot, pair, keepLocalBtn, keepCloudBtn, copyOutBtn, noticeBar]
                             (conflict_pending_decision_route::LocalResolutionKind kind) mutable -> winrt::fire_and_forget {
            if (resolvedRoot.empty()) co_return;
            std::error_code ec;
            auto relArt = pair.conflictCopyPath.lexically_relative(resolvedRoot).generic_wstring();
            auto relOrig = pair.originalPath.lexically_relative(resolvedRoot).generic_wstring();
            bool origExists = fs::is_regular_file(pair.originalPath, ec) && !ec;
            std::wstring batchId = std::to_wstring(GetTickCount64());

            if (kind == conflict_pending_decision_route::LocalResolutionKind::copy_out_to_inspect) {
                fs::path desktopDir;
                PWSTR kf = nullptr;
                if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Desktop, KF_FLAG_DEFAULT, nullptr, &kf)) && kf) {
                    desktopDir = fs::path(kf) / L"CloudSync-Conflict-Inspect";
                    CoTaskMemFree(kf);
                } else {
                    desktopDir = fs::temp_directory_path() / L"CloudSync-Conflict-Inspect";
                }
                fs::create_directories(desktopDir, ec);
                auto leaf = pair.conflictCopyPath.filename().wstring();
                auto plan = conflict_pending_decision_route::plan_cloud_local_resolution(
                    kind, resolvedRoot.wstring(), relArt, relOrig, origExists, false, batchId,
                    desktopDir.wstring(), leaf);
                if (!plan.valid) {
                    noticeBar.Severity(InfoBarSeverity::Error);
                    noticeBar.Message(hstring(ui::chinese() ? L"无法规划复制路径。" : L"Cannot plan copy-out destination."));
                    noticeBar.IsOpen(true);
                    co_return;
                }
                std::wstring err;
                bool ok = false;
                co_await winrt::resume_background();
                ok = lifetime->conflict_decision_execute_safe_plan(plan, resolvedRoot, err);
                co_await ui;
                if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
                if (ok) {
                    auto selectArg = L"/select," + conflict_pending_decision_route::detail::quote_windows_arg(plan.primary_target_path);
                    ShellExecuteW(nullptr, L"open", L"explorer.exe", selectArg.c_str(), nullptr, SW_SHOWNORMAL);
                    noticeBar.Severity(InfoBarSeverity::Success);
                    noticeBar.Message(hstring((ui::chinese() ? L"已复制到：" : L"Copied to: ") + plan.primary_target_path));
                } else {
                    noticeBar.Severity(InfoBarSeverity::Error);
                    noticeBar.Message(hstring((ui::chinese() ? L"复制失败：" : L"Copy failed: ") + err));
                }
                noticeBar.IsOpen(true);
                co_return;
            }

            keepLocalBtn.IsEnabled(false);
            keepCloudBtn.IsEnabled(false);
            copyOutBtn.IsEnabled(false);

            bool wasRunning = (lifetime->child != nullptr);
            if (wasRunning) {
                lifetime->hold_automatic_connection();
                lifetime->stop_agent(false);
                for (int i = 0; i < 30 && lifetime->child != nullptr; ++i) {
                    co_await winrt::resume_after(std::chrono::milliseconds(100));
                    co_await ui;
                    if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
                }
            }

            auto plan = conflict_pending_decision_route::plan_cloud_local_resolution(
                kind, resolvedRoot.wstring(), relArt, relOrig, origExists, false, batchId);
            if (!plan.valid) {
                noticeBar.Severity(InfoBarSeverity::Error);
                noticeBar.Message(hstring(ui::chinese() ? L"无法安全规划本地决策。" : L"Cannot safely plan local resolution."));
                noticeBar.IsOpen(true);
                keepLocalBtn.IsEnabled(true);
                keepCloudBtn.IsEnabled(true);
                copyOutBtn.IsEnabled(true);
                co_return;
            }

            std::wstring err;
            bool ok = false;
            co_await winrt::resume_background();
            ok = lifetime->conflict_decision_execute_safe_plan(plan, resolvedRoot, err);
            if (ok) {
                quick_conflict_clear_warning_best_effort(pair.originalPath);
                quick_conflict_clear_warning_best_effort(pair.conflictCopyPath);
            }
            co_await ui;
            if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
            if (ok) {
                noticeBar.Severity(InfoBarSeverity::Success);
                noticeBar.Message(hstring(ui::chinese()
                    ? L"已处理冲突（被替换版本已安全归档到 .cloudsync-work），资源管理器警告已清除。"
                    : L"Conflict resolved (replaced version archived in .cloudsync-work). Explorer warning cleared."));
                noticeBar.IsOpen(true);
                if (wasRunning) {
                    lifetime->safe([lifetime] { lifetime->launch(); }, true);
                }
                lifetime->conflict_decision_sync_from_app(true);
            } else {
                noticeBar.Severity(InfoBarSeverity::Error);
                noticeBar.Message(hstring((ui::chinese() ? L"处理失败（未丢失数据）：" : L"Resolution failed (no data loss): ") + err));
                noticeBar.IsOpen(true);
                keepLocalBtn.IsEnabled(true);
                keepCloudBtn.IsEnabled(true);
                copyOutBtn.IsEnabled(true);
            }
        };

        keepLocalBtn.Click([runPairAction](auto&&, auto&&) mutable {
            runPairAction(conflict_pending_decision_route::LocalResolutionKind::keep_local_copy);
        });
        keepCloudBtn.Click([runPairAction](auto&&, auto&&) mutable {
            runPairAction(conflict_pending_decision_route::LocalResolutionKind::keep_cloud_copy);
        });
        copyOutBtn.Click([runPairAction](auto&&, auto&&) mutable {
            runPairAction(conflict_pending_decision_route::LocalResolutionKind::copy_out_to_inspect);
        });
    }

    if (!pendingItems.empty()) {
        auto pendBody = StackPanel();
        pendBody.Spacing(8);
        pendBody.Children().Append(raw_text(hstring(ui::chinese()
            ? L"WPS 365 待确认记录"
            : L"WPS 365 pending reconciliation records"), 14, true));
        for (auto const& it : pendingItems) {
            std::wstring label = (it.kind == L"upload-revision")
                ? (ui::chinese() ? L"[未确认上传] " : L"[Unconfirmed upload] ")
                : (it.kind == L"remote-namespace")
                    ? (ui::chinese() ? L"[未确认重命名/移动] " : L"[Unconfirmed rename/move] ")
                    : (ui::chinese() ? L"[本地替换待结算] " : L"[Local replacement pending] ");
            auto row = raw_text(hstring(label + it.path + (it.size > 0 ? L" (" + conflict_decision_format_bytes(it.size) + L")" : L"")), 12);
            row.TextWrapping(TextWrapping::Wrap);
            row.IsTextSelectionEnabled(true);
            pendBody.Children().Append(row);
        }

        auto pendActions = StackPanel();
        pendActions.Orientation(Orientation::Horizontal);
        pendActions.Spacing(8);
        if (pendingHasClearable) {
            auto clearBtn = Button();
            clearBtn.Content(box_value(hstring(ui::chinese() ? L"清理未确认记录并继续同步" : L"Clear unconfirmed records & resume")));
            apply_danger_button(clearBtn, rootTheme);
            clearBtn.Click([lifetime, ui, win, resolvedRoot, resolvedState, clearBtn, noticeBar](auto&&, auto&&) mutable -> winrt::fire_and_forget {
                clearBtn.IsEnabled(false);
                if (lifetime->child != nullptr) {
                    lifetime->hold_automatic_connection();
                    lifetime->stop_agent(false);
                    for (int i = 0; i < 30 && lifetime->child != nullptr; ++i) {
                        co_await winrt::resume_after(std::chrono::milliseconds(100));
                        co_await ui;
                        if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
                    }
                }
                ConflictDecisionExecOutput exec{};
                co_await winrt::resume_background();
                exec = conflict_decision_invoke_isolated_cli(
                    L"wps-pending-clear --root " + quote(resolvedRoot.wstring()) +
                    L" --state " + quote(resolvedState.wstring()) +
                    L" --kind all-unconfirmed --confirm-user-decision",
                    30000);
                co_await ui;
                if (lifetime->quitting || lifetime->quickConflictWindow != win) co_return;
                if (exec.ok) {
                    lifetime->conflictDecisionWpsAttention = wps_watch_ui::Attention::None;
                    lifetime->conflictDecisionWpsPendingChecked = false;
                    lifetime->conflictDecisionWpsPendingItems.clear();
                    lifetime->conflictDecisionWpsPendingHasClearable = false;
                    lifetime->conflictDecisionWpsPendingHasLocalReplace = false;
                    lifetime->wpsStartup = {};
                    noticeBar.Severity(InfoBarSeverity::Success);
                    noticeBar.Message(hstring(ui::chinese()
                        ? L"已清理卡住的未确认记录并恢复同步（本地与云端文件未改动）。"
                        : L"Cleared stuck unconfirmed records and resumed sync."));
                    noticeBar.IsOpen(true);
                    lifetime->safe([lifetime] { lifetime->launch(); }, true);
                    lifetime->conflict_decision_sync_from_app();
                } else {
                    noticeBar.Severity(InfoBarSeverity::Error);
                    noticeBar.Message(hstring(ui::chinese()
                        ? L"清理失败，请先断开同步后重试。"
                        : L"Failed to clear pending records. Disconnect sync and retry."));
                    noticeBar.IsOpen(true);
                    clearBtn.IsEnabled(true);
                }
            });
            pendActions.Children().Append(clearBtn);
        }
        if (pendingHasLocalReplace) {
            auto openSettleBtn = Button();
            openSettleBtn.Content(box_value(hstring(ui::chinese() ? L"打开完整结算面板" : L"Open settlement panel")));
            openSettleBtn.Click([lifetime, win](auto&&, auto&&) {
                try { win.Close(); } catch (...) {}
                lifetime->show_settings(0);
            });
            pendActions.Children().Append(openSettleBtn);
        }
        pendBody.Children().Append(pendActions);
        bodyPanel.Children().Append(makeSectionCard(pendBody));
    }
}
