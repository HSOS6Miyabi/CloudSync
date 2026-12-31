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
    KeyAction action = KeyAction::Setup;
    StackPanel root, form;
    TextBlock status, explanation, validation;
    Button setup, backup, restore, submit, cancel;
    PasswordBox password, confirmation, salt;
    std::function<void(KeyAction, std::shared_ptr<KeyInput>)> send;

    static void caption(Button const& control, std::wstring const& text) {
        auto label = raw_text(hstring(text), 13);
        label.TextWrapping(TextWrapping::Wrap);
        control.Content(label);
        Automation::AutomationProperties::SetName(control, hstring(text));
    }
    static void field(PasswordBox const& box, wchar_t const* id) {
        box.MinWidth(0);
        box.HorizontalAlignment(HorizontalAlignment::Stretch);
        box.PasswordRevealMode(PasswordRevealMode::Hidden);
        box.Paste([](auto&&, auto const& e){ e.Handled(true); });
        Automation::AutomationProperties::SetAutomationId(box, id);
    }
    static void heading(PasswordBox const& box, std::wstring const& text) {
        auto label = raw_text(hstring(text), 13);
        label.TextWrapping(TextWrapping::Wrap);
        box.Header(label);
        Automation::AutomationProperties::SetName(box, hstring(text));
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
    void dismiss() {
        clear_inputs();
        form.Visibility(Visibility::Collapsed);
        validation.Text(L"");
        validation.Visibility(Visibility::Collapsed);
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
        auto text = next == State::Ready ? tr_text(L"Key configured", L"已设置密钥")
            : next == State::Empty ? tr_text(L"No key set", L"未设置密钥")
            : next == State::Missing ? tr_text(L"Restore the existing key to use encrypted files.", L"请恢复原密钥，以便使用已加密的文件。")
            : tr_text(L"Unable to check the key. Refresh the policy.", L"暂时无法核对密钥，请刷新策略。");
        if (next == State::External) text = tr_text(L"This key is managed externally. It cannot be exported or replaced here.",
                                                   L"此密钥由外部凭据管理，无法在这里导出或替换。");
        if (locked) text = tr_text(L"No key set. This workspace already uses a fixed format. Set up encryption in a new workspace before syncing.",
                                   L"未设置密钥。此工作区的存储格式已固定。如需加密，请在新工作区首次同步前设置密钥。");
        if (localOnly && next == State::Empty)
            text = tr_text(L"No key set. You can save a key on this device. This workspace will keep its current format and encryption will stay off.",
                           L"未设置密钥。可先在本机保存密钥，当前工作区的同步格式不变，加密仍保持关闭。");
        if (localOnly && next == State::Ready) text = local_key_saved();
        caption(restore, localOnly ? tr_text(L"Import key backup", L"导入密钥备份") : tr_text(L"Restore from backup", L"从备份恢复"));
        status.Text(hstring(text));
    }
    bool can(KeyAction mode) const noexcept {
        if (locked) return false;
        if (mode == KeyAction::Setup) return state == State::Empty;
        if (mode == KeyAction::Export) return state == State::Ready;
        return state == State::Empty || state == State::Missing;
    }
    void open(KeyAction mode) {
        if (!can(mode)) return;
        if (action != mode) dismiss();
        action = mode;
        const bool creating = mode == KeyAction::Setup;
        const bool saving = mode == KeyAction::Export;
        auto help = creating
            ? tr_text(L"Use at least 12 characters. Back up the key before encrypting files.",
                      L"建议使用至少 12 个字符的口令。请在加密文件前备份密钥。")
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
        caption(submit, creating ? tr_text(L"Save key", L"保存密钥") :
            saving ? tr_text(L"Choose where to save", L"选择保存位置") : tr_text(L"Choose backup file", L"选择备份文件"));
        form.Visibility(Visibility::Visible);
        password.Focus(FocusState::Programmatic);
        password.StartBringIntoView();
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
        if (!send || !can(action) || form.Visibility() != Visibility::Visible || !submit.IsEnabled()) return;
        auto input = std::make_shared<KeyInput>();
        input->password = password.Password();
        int length = byte_count(input->password);
        if (length < (action == KeyAction::Restore ? 1 : 12) ||
            length > (action == KeyAction::Setup ? 4096 : 1024)) {
            reject(action == KeyAction::Restore
                ? tr_text(L"Enter the password used for this backup.", L"请输入创建此备份时使用的密码。")
                : tr_text(L"Check the password length. Try 12 or more characters.", L"请检查口令长度，建议使用至少 12 个字符。"), password);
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
    static std::shared_ptr<ContentKeyPanel> create() {
        auto ptr = std::make_shared<ContentKeyPanel>();
        auto& p = *ptr;
        auto weak = p.weak_from_this();
        p.root.Spacing(8);
        p.root.Margin({0,6,0,0});
        p.form.Spacing(10);
        for (auto const& text : {p.status, p.explanation, p.validation}) {
            text.FontSize(13);
            text.LineHeight(20);
            text.TextWrapping(TextWrapping::Wrap);
        }
        Automation::AutomationProperties::SetAutomationId(p.status, L"ContentKeyStatus");
        Automation::AutomationProperties::SetLiveSetting(p.validation, Automation::Peers::AutomationLiveSetting::Polite);
        p.root.Children().Append(p.status);
        auto add = [](StackPanel const& row, Button const& btn, wchar_t const* id, std::wstring const& text) {
            btn.MinWidth(0);
            btn.HorizontalAlignment(HorizontalAlignment::Stretch);
            btn.Padding({10,6,10,6});
            caption(btn, text);
            Automation::AutomationProperties::SetAutomationId(btn, id);
            row.Children().Append(btn);
        };
        add(p.root, p.setup, L"ContentKeySetup", tr_text(L"Set encryption key", L"设置密钥"));
        add(p.root, p.backup, L"ContentKeyExport", tr_text(L"Export key backup", L"导出密钥备份"));
        add(p.root, p.restore, L"ContentKeyRestore", tr_text(L"Restore from backup", L"从备份恢复"));
        p.setup.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Setup); });
        p.backup.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Export); });
        p.restore.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->open(KeyAction::Restore); });
        p.form.Children().Append(p.explanation);
        field(p.password, L"ContentKeyPassword");
        field(p.confirmation, L"ContentKeyConfirm");
        field(p.salt, L"ContentKeySecondPassword");
        heading(p.salt, tr_text(L"Second password (optional)", L"第二密码（可选）"));
        p.form.Children().Append(p.password);
        p.form.Children().Append(p.confirmation);
        p.form.Children().Append(p.salt);
        p.form.Children().Append(p.validation);
        add(p.form, p.submit, L"ContentKeySubmit", tr_text(L"Save key", L"保存密钥"));
        add(p.form, p.cancel, L"ContentKeyCancel", tr_text(L"Cancel", L"取消"));
        apply_accent_style(p.submit);
        p.submit.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->accept(); });
        p.cancel.Click([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->dismiss(); });
        p.root.Unloaded([weak](auto&&,auto&&){ if (auto live=weak.lock()) live->clear_inputs(); });
        p.root.Children().Append(p.form);
        p.dismiss();
        p.update(State::Unsupported);
        return ptr;
    }
};
