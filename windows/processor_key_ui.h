#pragma once
// Included inside processor_policy_ui. No secret is part of the policy model,
// automation labels, error text or CLI arguments.
enum class KeyAction { Setup, Export, Restore };
struct KeyInput final {
    std::wstring password, salt;
    KeyInput() = default;
    KeyInput(KeyInput const&) = delete;
    KeyInput& operator=(KeyInput const&) = delete;
    void clear() noexcept {
        for (auto text : {&password, &salt}) {
            SecureZeroMemory(text->data(), text->size() * sizeof(wchar_t));
            text->clear();
        }
    }
    ~KeyInput() { clear(); }
};

struct ContentKeyPanel : std::enable_shared_from_this<ContentKeyPanel> {
    using State = processor_keys::State;
    State state = State::Unsupported;
    bool locked = false;
    bool localOnly = false;
    bool dialogOpen = false;
    bool modalShowing = false;
    bool insideOuterDialog = false;
    bool pillReady = false;
    bool pillWarning = false;
    KeyAction action = KeyAction::Setup;
    StackPanel root, actionsRow, form;
    Border statusPill, formCard;
    TextBlock statusPillText, status, explanation, validation;
    Button setup, backup, restore, submit, cancel;
    PasswordBox password, confirmation, salt;
    ContentDialog activeDialog{nullptr};
    std::function<void(KeyAction, std::shared_ptr<KeyInput>)> send;

    static void caption(Button const& control, std::wstring const& text) {
        auto label = raw_text(hstring(text), 13);
        label.TextWrapping(TextWrapping::NoWrap);
        control.Content(label);
        Automation::AutomationProperties::SetName(control, hstring(text));
    }
    static void field(PasswordBox const& box, wchar_t const* id) {
        box.MinWidth(0);
        box.HorizontalAlignment(HorizontalAlignment::Stretch);
        box.PasswordRevealMode(PasswordRevealMode::Hidden);
        Automation::AutomationProperties::SetAutomationId(box, id);
    }
    static void heading(PasswordBox const& box, std::wstring const& text) {
        auto label = raw_text(hstring(text), 13);
        label.TextWrapping(TextWrapping::Wrap);
        box.Header(label);
        Automation::AutomationProperties::SetName(box, hstring(text));
    }
    ElementTheme current_theme() const noexcept {
        return theme_brushes::element_theme_or_default(root);
    }
    static void apply_pill_style(Border const& pill, TextBlock const& label, bool ready, bool warning, ElementTheme theme) {
        if (!pill || !label) return;
        auto const* bgKey = ready ? L"SystemFillColorSuccessBackgroundBrush"
            : warning ? L"SystemFillColorCautionBackgroundBrush"
            : L"ControlAltFillColorSecondaryBrush";
        auto const* fgKey = ready ? L"SystemFillColorSuccessBrush"
            : warning ? L"SystemFillColorCautionBrush"
            : L"TextFillColorSecondaryBrush";
        pill.Background(theme_brushes::lookup_brush(bgKey, theme));
        label.Foreground(theme_brushes::lookup_brush(fgKey, theme));
    }
    void refresh_theme(ElementTheme theme) {
        auto const effective = theme_brushes::resolve_effective_theme(theme);
        apply_pill_style(statusPill, statusPillText, pillReady, pillWarning, effective);
        if (validation) validation.Foreground(theme_brushes::critical_brush(effective));
        if (formCard) {
            formCard.Background(theme_brushes::card_background_brush(effective));
            formCard.BorderBrush(theme_brushes::card_stroke_brush(effective));
        }
        if (activeDialog) {
            try { activeDialog.RequestedTheme(effective); } catch (...) {}
        }
    }
    void clear_inputs() noexcept {
        for (auto const& box : {password, confirmation, salt}) {
            try { box.Password(L""); } catch (...) {}
        }
    }
    void set_enabled(bool value) {
        for (auto const& btn : {setup, backup, restore, submit, cancel}) btn.IsEnabled(value);
        for (auto const& box : {password, confirmation, salt}) box.IsEnabled(value);
    }
    void detach_form() {
        if (activeDialog) {
            try { activeDialog.Content(nullptr); } catch (...) {}
        }
        if (formCard) {
            try { formCard.Child(nullptr); } catch (...) {}
        }
    }
    void dismiss() {
        clear_inputs();
        dialogOpen = false;
        validation.Text(L"");
        validation.Visibility(Visibility::Collapsed);
        form.Visibility(Visibility::Collapsed);
        formCard.Visibility(Visibility::Collapsed);
        if (activeDialog) {
            auto dlg = activeDialog;
            activeDialog = nullptr;
            try { dlg.Hide(); } catch (...) {}
            try { dlg.Content(nullptr); } catch (...) {}
        }
    }
    static std::wstring local_key_saved() {
        return tr_text(L"Key saved on this device. Existing files and the sync format have not changed.",
                       L"密钥已保存在本机。现有文件和同步格式未改变。");
    }
    void update(State next, bool formatBound = false, bool local = false) {
        const bool blocked = formatBound && next == State::Empty && !local;
        if (state != next || blocked != locked || local != localOnly) dismiss();
        state = next;
        locked = blocked;
        localOnly = local;
        root.Visibility(next == State::Unsupported ? Visibility::Collapsed : Visibility::Visible);
        setup.Visibility(can(KeyAction::Setup) ? Visibility::Visible : Visibility::Collapsed);
        backup.Visibility(next == State::Ready ? Visibility::Visible : Visibility::Collapsed);
        restore.Visibility(can(KeyAction::Restore) ? Visibility::Visible : Visibility::Collapsed);
        const bool anyAction = setup.Visibility() == Visibility::Visible ||
            backup.Visibility() == Visibility::Visible ||
            restore.Visibility() == Visibility::Visible;
        actionsRow.Visibility(anyAction ? Visibility::Visible : Visibility::Collapsed);

        std::wstring pillText = tr_text(L"Not set", L"未设置");
        bool isReady = false, isWarn = false;
        if (next == State::Ready) { pillText = tr_text(L"Configured", L"已配置"); isReady = true; }
        else if (next == State::Missing) { pillText = tr_text(L"Missing", L"需恢复"); isWarn = true; }
        else if (next == State::External) { pillText = tr_text(L"External", L"外部管理"); }
        else if (locked) { pillText = tr_text(L"Locked", L"格式已固定"); isWarn = true; }
        else if (next != State::Empty) { pillText = tr_text(L"Unknown", L"待核对"); isWarn = true; }
        pillReady = isReady;
        pillWarning = isWarn;
        statusPillText.Text(hstring(pillText));
        apply_pill_style(statusPill, statusPillText, isReady, isWarn, current_theme());

        auto text = next == State::Ready ? tr_text(L"Key configured on this device.", L"本机已配置加密密钥。")
            : next == State::Empty ? tr_text(L"No key configured yet.", L"尚未配置加密密钥。")
            : next == State::Missing ? tr_text(L"Restore the original key to access encrypted files.", L"请恢复原密钥，以便使用已加密的文件。")
            : tr_text(L"Unable to check the key. Refresh the policy.", L"暂时无法核对密钥，请刷新策略。");
        if (next == State::External) text = tr_text(L"Managed externally. Cannot export or replace here.",
                                                   L"由外部凭据管理，无法在此导出或替换。");
        if (locked) text = tr_text(L"Format is fixed. Set a key in a new workspace before syncing.",
                                   L"存储格式已固定。如需加密，请在新工作区首次同步前设置密钥。");
        if (localOnly && next == State::Empty)
            text = tr_text(L"Save a key on this device. Current sync format stays unchanged.",
                           L"可先在本机保存密钥；当前工作区格式不变，加密仍保持关闭。");
        if (localOnly && next == State::Ready) text = local_key_saved();
        caption(setup, tr_text(L"Set key", L"设置密钥"));
        caption(backup, tr_text(L"Export backup", L"导出备份"));
        caption(restore, localOnly ? tr_text(L"Import backup", L"导入备份") : tr_text(L"Restore backup", L"恢复备份"));
        status.Text(hstring(text));
    }
    bool can(KeyAction mode) const noexcept {
        if (locked) return false;
        if (mode == KeyAction::Setup) return state == State::Empty;
        if (mode == KeyAction::Export) return state == State::Ready;
        return state == State::Empty || state == State::Missing;
    }
    void show_modal(std::wstring const& titleText, XamlRoot const& xamlRoot) {
        if (!xamlRoot || modalShowing || insideOuterDialog) {
            detach_form();
            formCard.Child(form);
            form.Visibility(Visibility::Visible);
            formCard.Visibility(Visibility::Visible);
            dialogOpen = true;
            password.Focus(FocusState::Programmatic);
            password.StartBringIntoView();
            return;
        }
        detach_form();
        form.Visibility(Visibility::Visible);
        formCard.Visibility(Visibility::Collapsed);
        ContentDialog dlg;
        dlg.XamlRoot(xamlRoot);
        dlg.RequestedTheme(current_theme());
        dlg.Title(box_value(hstring(titleText)));
        dlg.Resources().Insert(box_value(L"ContentDialogMaxWidth"), box_value(460.0));
        dlg.DefaultButton(ContentDialogButton::None);
        dlg.Content(form);
        activeDialog = dlg;
        dialogOpen = true;
        auto weak = weak_from_this();
        [](std::weak_ptr<ContentKeyPanel> w, ContentDialog dialog) -> winrt::fire_and_forget {
            auto live = w.lock();
            if (!live) co_return;
            ::ui_guards::BoolScopeGuard guard(live->modalShowing);
            if (!guard) co_return;
            try {
                co_await dialog.ShowAsync();
            } catch (...) {
                if (auto again = w.lock(); again && again->activeDialog == dialog) {
                    again->detach_form();
                    again->activeDialog = nullptr;
                    again->formCard.Child(again->form);
                    again->form.Visibility(Visibility::Visible);
                    again->formCard.Visibility(Visibility::Visible);
                }
                co_return;
            }
            if (auto again = w.lock(); again && again->activeDialog == dialog) {
                again->clear_inputs();
                again->detach_form();
                again->activeDialog = nullptr;
                again->dialogOpen = false;
                again->form.Visibility(Visibility::Collapsed);
            }
        }(weak, dlg);
        password.Focus(FocusState::Programmatic);
    }
    void open(KeyAction mode) {
        if (!can(mode)) return;
        if (action != mode) dismiss();
        action = mode;
        const bool creating = mode == KeyAction::Setup;
        const bool saving = mode == KeyAction::Export;
        auto titleText = creating ? tr_text(L"Set encryption key", L"设置加密密钥")
            : saving ? tr_text(L"Export key backup", L"导出密钥备份")
            : (localOnly ? tr_text(L"Import key backup", L"导入密钥备份") : tr_text(L"Restore key from backup", L"从备份恢复密钥"));
        auto help = creating
            ? tr_text(L"Set an encryption passphrase and back up your key before encrypting files.",
                      L"请设置加密口令，并在加密文件前备份密钥。")
            : saving ? tr_text(L"Use a different password from either encryption password. Save a new file outside the sync folder and keep the password separately.",
                               L"备份密码不能与加密口令或第二密码相同。请选择同步目录外的新文件，并将密码分开保管。")
            : tr_text(L"Enter the backup password, then choose your key backup. An existing key cannot be replaced.",
                      L"请输入备份密码，再选择密钥备份文件。已有密钥不会被替换。");
        if (localOnly && !saving)
            help += tr_text(L" Saving this key will not enable encryption.", L"保存密钥不会开启加密。");
        explanation.Text(hstring(help));
        heading(password, creating ? tr_text(L"Encryption passphrase", L"加密口令") : tr_text(L"Backup password", L"备份密码"));
        heading(confirmation, creating ? tr_text(L"Confirm passphrase", L"确认加密口令") : tr_text(L"Confirm backup password", L"确认备份密码"));
        confirmation.Visibility(creating || saving ? Visibility::Visible : Visibility::Collapsed);
        salt.Visibility(creating ? Visibility::Visible : Visibility::Collapsed);
        validation.Text(L"");
        validation.Visibility(Visibility::Collapsed);
        caption(submit, creating ? tr_text(L"Save key", L"保存密钥") :
            saving ? tr_text(L"Choose where to save", L"选择保存位置") : tr_text(L"Choose backup file", L"选择备份文件"));
        XamlRoot xr{nullptr};
        try { xr = root.XamlRoot(); } catch (...) {}
        show_modal(titleText, xr);
    }
    bool ready_or_guide() {
        if (state == State::Ready || state == State::Unsupported || state == State::External) return true;
        if (locked) status.StartBringIntoView();
        else if (state == State::Empty) open(KeyAction::Setup);
        else if (state == State::Missing) open(KeyAction::Restore);
        else status.StartBringIntoView();
        return false;
    }
    static int byte_count(std::wstring const& text) noexcept {
        if (text.empty()) return 0;
        if (text.size() > 4096 || text.find(L'\0') != std::wstring::npos) return -1;
        auto length = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text.data(),
            static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr);
        return length ? length : -1;
    }
    void reject(std::wstring const& warning, PasswordBox const& target) {
        validation.Text(hstring(warning));
        validation.Visibility(Visibility::Visible);
        target.Focus(FocusState::Programmatic);
        validation.StartBringIntoView();
    }
    void accept() {
        if (!send || !can(action) || !dialogOpen || !submit.IsEnabled()) return;
        auto input = std::make_shared<KeyInput>();
        input->password = password.Password();
        int length = byte_count(input->password);
        if (length < 1 ||
            length > (action == KeyAction::Setup ? 4096 : 1024)) {
            reject(action == KeyAction::Restore
                ? tr_text(L"Enter the password used for this backup.", L"请输入创建此备份时使用的密码。")
                : tr_text(L"Enter a non-empty passphrase within the maximum length.", L"请输入加密口令（不能为空且不超过长度上限）。"), password);
            return;
        }
        if (action != KeyAction::Restore) {
            auto repeated = confirmation.Password();
            if (std::wstring_view(repeated) != std::wstring_view(input->password)) {
                confirmation.Password(L"");
                reject(tr_text(L"The passwords do not match. Try again.", L"两次输入不一致，请重新确认。"), confirmation);
                return;
            }
        }
        if (action == KeyAction::Setup) {
            input->salt = salt.Password();
            auto size = byte_count(input->salt);
            if (size < 0 || size > 4096) {
                reject(tr_text(L"Shorten the second password or leave it blank.", L"请缩短第二密码，或留空。"), salt);
                return;
            }
        }
        dismiss();
        send(action, std::move(input));
    }
    static std::shared_ptr<ContentKeyPanel> create(bool insideDialog = false) {
        auto ptr = std::make_shared<ContentKeyPanel>();
        auto& p = *ptr;
        p.insideOuterDialog = insideDialog;
        auto weak = p.weak_from_this();
        p.root.Spacing(8);
        p.root.Margin({0,4,0,0});

        // Compact status row with pill badge (Grid so status text wraps cleanly without clipping)
        Grid statusRow;
        statusRow.ColumnSpacing(8);
        ColumnDefinition pillCol;
        pillCol.Width(GridLengthHelper::Auto());
        ColumnDefinition textCol;
        textCol.Width({1, GridUnitType::Star});
        statusRow.ColumnDefinitions().Append(pillCol);
        statusRow.ColumnDefinitions().Append(textCol);
        p.statusPill.CornerRadius({4,4,4,4});
        p.statusPill.Padding({8,2,8,2});
        p.statusPill.VerticalAlignment(VerticalAlignment::Top);
        p.statusPillText.FontSize(11.5);
        p.statusPillText.FontWeight(Microsoft::UI::Text::FontWeights::SemiBold());
        p.statusPill.Child(p.statusPillText);
        p.status.FontSize(12);
        p.status.LineHeight(17);
        p.status.TextWrapping(TextWrapping::Wrap);
        p.status.VerticalAlignment(VerticalAlignment::Center);
        apply_secondary_foreground(p.status);
        Automation::AutomationProperties::SetAutomationId(p.status, L"ContentKeyStatus");
        Grid::SetColumn(p.statusPill, 0);
        Grid::SetColumn(p.status, 1);
        statusRow.Children().Append(p.statusPill);
        statusRow.Children().Append(p.status);
        p.root.Children().Append(statusRow);

        // Compact horizontal action bar
        p.actionsRow.Orientation(Orientation::Horizontal);
        p.actionsRow.Spacing(8);
        auto addAction = [](StackPanel const& row, Button const& btn, wchar_t const* id, std::wstring const& text) {
            btn.MinWidth(0);
            btn.HorizontalAlignment(HorizontalAlignment::Left);
            btn.Padding({12,5,12,5});
            caption(btn, text);
            Automation::AutomationProperties::SetAutomationId(btn, id);
            row.Children().Append(btn);
        };
        addAction(p.actionsRow, p.setup, L"ContentKeySetup", tr_text(L"Set key", L"设置密钥"));
        addAction(p.actionsRow, p.backup, L"ContentKeyExport", tr_text(L"Export backup", L"导出备份"));
        addAction(p.actionsRow, p.restore, L"ContentKeyRestore", tr_text(L"Restore backup", L"恢复备份"));
        p.root.Children().Append(p.actionsRow);
        p.setup.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Setup); });
        p.backup.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Export); });
        p.restore.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Restore); });

        // Clean form used inside ContentDialog (or card fallback when nested in an outer dialog)
        p.form.Spacing(12);
        p.form.MinWidth(340);
        p.explanation.FontSize(13);
        p.explanation.LineHeight(19);
        p.explanation.TextWrapping(TextWrapping::Wrap);
        apply_secondary_foreground(p.explanation);
        p.validation.FontSize(12.5);
        p.validation.LineHeight(18);
        p.validation.TextWrapping(TextWrapping::Wrap);
        p.validation.Foreground(theme_brushes::critical_brush(p.current_theme()));
        Automation::AutomationProperties::SetLiveSetting(p.validation, Automation::Peers::AutomationLiveSetting::Polite);
        p.form.Children().Append(p.explanation);
        field(p.password, L"ContentKeyPassword");
        field(p.confirmation, L"ContentKeyConfirm");
        field(p.salt, L"ContentKeySecondPassword");
        heading(p.salt, tr_text(L"Second password (optional)", L"第二密码（可选）"));
        p.form.Children().Append(p.password);
        p.form.Children().Append(p.confirmation);
        p.form.Children().Append(p.salt);
        p.form.Children().Append(p.validation);

        StackPanel formButtons;
        formButtons.Orientation(Orientation::Horizontal);
        formButtons.HorizontalAlignment(HorizontalAlignment::Right);
        formButtons.Spacing(8);
        formButtons.Margin({0,4,0,0});
        auto addFormBtn = [](StackPanel const& row, Button const& btn, wchar_t const* id, std::wstring const& text) {
            btn.MinWidth(88);
            btn.Padding({14,6,14,6});
            caption(btn, text);
            Automation::AutomationProperties::SetAutomationId(btn, id);
            row.Children().Append(btn);
        };
        addFormBtn(formButtons, p.cancel, L"ContentKeyCancel", tr_text(L"Cancel", L"取消"));
        addFormBtn(formButtons, p.submit, L"ContentKeySubmit", tr_text(L"Save key", L"保存密钥"));
        apply_accent_style(p.submit);
        p.form.Children().Append(formButtons);
        p.submit.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->accept(); });
        p.cancel.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->dismiss(); });

        p.formCard.CornerRadius({8,8,8,8});
        p.formCard.Padding({14,12,14,12});
        p.formCard.BorderThickness({1,1,1,1});
        theme_brushes::bind_card(p.formCard);
        p.formCard.Visibility(Visibility::Collapsed);
        p.root.Children().Append(p.formCard);

        p.root.ActualThemeChanged([weak](FrameworkElement const& el, auto&&) {
            if (auto live = weak.lock()) live->refresh_theme(el.ActualTheme());
        });
        p.root.Loaded([weak](auto const&, auto&&) {
            if (auto live = weak.lock()) live->refresh_theme(live->current_theme());
        });
        p.root.Unloaded([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->dismiss(); });
        p.dismiss();
        p.update(State::Unsupported);
        return ptr;
    }
};
