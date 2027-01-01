// Included inside struct App in windows/main.cpp.
// Dedicated Marker2 Data Pack Desktop enrollment, persistent single-owner
// scheduler control center, conflict/delete-HOLD/move/tombstone recovery, and
// system tray host. Strictly isolated from ordinary sync and ManagedLocal V1.

static constexpr wchar_t packedM2RecordValueName[] = L"ManagedPackedMarker2V1";
static constexpr wchar_t packedM2GrantValueName[] = L"ManagedPackedMasterGrantV1";
static constexpr wchar_t packedM2TrayClassName[] = L"CloudSync.Marker2TrayHost";
static constexpr UINT packedM2TrayCallbackMsg = WM_APP + 142;

struct PackedM2SavedRecord {
    std::wstring submode = L"desktop"; // "desktop" or "batch_enrolled"
    managed_packed_master_grant::Binding grant{};
    fs::path workspace;
    fs::path state;
    fs::path repository;
    fs::path storage;
    fs::path controlRoot;
    uint64_t targetBytes = 16ull * 1024ull * 1024ull;
    std::wstring compression = L"zstd";
    bool contentCrypt = false;
    uint64_t intervalMs = 5000;
    std::wstring folderRules;
};

struct PackedM2ExecOutput {
    bool ok = false;
    DWORD exitCode = 1;
    std::string rawJson;
    std::wstring diag;
};

bool packedM2Busy = false;
bool packedM2RefreshBusy = false;
bool packedM2EntryChecking = false;
Button packedM2AddButton{nullptr};
TextBlock packedM2EntryHint{nullptr};

HWND packedM2TrayHwnd = nullptr;
HICON packedM2TrayHicon = nullptr;
bool packedM2TrayRegistered = false;
int packedM2TrayIconState = -1;
UINT packedM2TaskbarCreatedMsg = 0;
Microsoft::UI::Dispatching::DispatcherQueueTimer packedM2Timer{nullptr};

std::optional<PackedM2SavedRecord> packedM2Record;
std::wstring packedM2CurrentPhase = L"unavailable";
bool packedM2DaemonAlive = false;
bool packedM2PauseConfirmed = false;
bool packedM2StickyStop = false;
bool packedM2ControlOnly = true;
bool packedM2ActiveOwner = false;

// Setup controls
ComboBox packedM2ModeCombo{nullptr};
StackPanel packedM2NewPanel{nullptr};
StackPanel packedM2EnrollPanel{nullptr};
TextBox packedM2WorkspaceBox{nullptr};
TextBox packedM2RepoBox{nullptr};
ComboBox packedM2TargetCombo{nullptr};
ComboBox packedM2CompCombo{nullptr};
CheckBox packedM2CryptCheck{nullptr};
TextBox packedM2RulesBox{nullptr};
TextBox packedM2IntervalBox{nullptr};
TextBox packedM2ExistingStateBox{nullptr};
PasswordBox packedM2MasterBox{nullptr};
PasswordBox packedM2ConfirmBox{nullptr};
Button packedM2SubmitBtn{nullptr};
ProgressBar packedM2Progress{nullptr};
TextBlock packedM2ActionStatus{nullptr};

// Dashboard controls
Border packedM2PhaseBadge{nullptr};
TextBlock packedM2PhaseText{nullptr};
TextBlock packedM2DaemonText{nullptr};
TextBlock packedM2WakeText{nullptr};
TextBlock packedM2GenText{nullptr};
TextBlock packedM2BoundaryText{nullptr};
Button packedM2EnableBtn{nullptr};
Button packedM2WakeBtn{nullptr};
Button packedM2PauseBtn{nullptr};
Button packedM2ResumeBtn{nullptr};
Button packedM2StopBtn{nullptr};
Button packedM2RefreshBtn{nullptr};
Button packedM2ColdReadBtn{nullptr};
Button packedM2RecoverMissingBtn{nullptr};
Button packedM2ConfirmDeleteBtn{nullptr};
Button packedM2ApproveMoveBtn{nullptr};
Button packedM2ReconcileHeadBtn{nullptr};
Button packedM2RestoreTombBtn{nullptr};
ListView packedM2LiveList{nullptr};
ListView packedM2SingletonList{nullptr};
ListView packedM2IssueList{nullptr};
ListView packedM2TombstoneList{nullptr};
PasswordBox packedM2ReauthBox{nullptr};
std::vector<std::pair<std::wstring, std::wstring>> packedM2LiveCache;
std::vector<std::pair<std::wstring, std::wstring>> packedM2SingletonCache;
std::vector<std::pair<std::wstring, std::wstring>> packedM2IssueCache;
std::vector<std::wstring> packedM2IssueKinds;
std::vector<std::pair<std::wstring, std::wstring>> packedM2TombstoneCache;

static ListView packed_m2_make_list_view(double maxHeight, wchar_t const* automationId, std::wstring const& accessibleName) {
    ListView lv;
    lv.SelectionMode(ListViewSelectionMode::Single);
    lv.MaxHeight(maxHeight);
    lv.Padding({0, 2, 0, 2});
    lv.CornerRadius({8, 8, 8, 8});
    lv.HorizontalAlignment(HorizontalAlignment::Stretch);
    lv.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(lv, automationId);
    Automation::AutomationProperties::SetName(lv, hstring(accessibleName));
    return lv;
}

static ListViewItem packed_m2_make_list_item(std::wstring const& label, std::wstring const& tag) {
    auto body = raw_text(hstring(label), 13);
    body.TextWrapping(TextWrapping::Wrap);
    body.Margin({0, 2, 0, 2});
    ListViewItem item;
    item.Content(body);
    item.Tag(box_value(hstring(tag)));
    item.MinHeight(40);
    item.Padding({10, 6, 10, 6});
    item.Margin({0, 2, 0, 2});
    item.CornerRadius({6, 6, 6, 6});
    item.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    ToolTipService::SetToolTip(item, box_value(hstring(label)));
    Automation::AutomationProperties::SetName(item, hstring(label));
    return item;
}

std::wstring packed_m2_tr(wchar_t const* en, wchar_t const* zh) const {
    return ui::chinese() ? zh : en;
}

void packed_m2_set_status(std::wstring const& msg) {
    if (packedM2ActionStatus) {
        packedM2ActionStatus.Text(hstring(msg));
    }
}

fs::path packed_m2_state_parent() const {
    return fs::path(local_app_data()) / L"CloudSync" / L"ManagedPackedMarker2" / profileId;
}

fs::path packed_m2_allocate_new_state() const {
    if (!managed_master_cache::valid_profile(profileId)) {
        throw std::runtime_error("Invalid marker2 profile name");
    }
    auto cur = fs::path(local_app_data());
    for (auto seg : {std::wstring(L"CloudSync"), std::wstring(L"ManagedPackedMarker2"), profileId}) {
        cur /= seg;
        std::error_code ec;
        if (!fs::exists(cur, ec) && !ec) {
            fs::create_directory(cur, ec);
        }
        auto attrs = GetFileAttributesW(cur.c_str());
        if (ec || attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) == 0 ||
            (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0) {
            throw std::runtime_error("Cannot prepare private marker2 state directory");
        }
    }
    auto stateDir = cur / (L"state-" + storage_id());
    std::error_code ec;
    if (fs::exists(stateDir, ec)) {
        throw std::runtime_error("Marker2 state path already exists");
    }
    return stateDir;
}

static std::wstring packed_m2_serialize_record(PackedM2SavedRecord const& rec) {
    using Json = Windows::Data::Json::JsonObject;
    using Val = Windows::Data::Json::JsonValue;
    Json j;
    j.Insert(L"schema", Val::CreateNumberValue(1));
    j.Insert(L"mode", Val::CreateStringValue(L"managed_packed_marker2_v1"));
    j.Insert(L"submode", Val::CreateStringValue(hstring(rec.submode)));
    j.Insert(L"profile", Val::CreateStringValue(hstring(rec.grant.profile)));
    j.Insert(L"repository_id", Val::CreateStringValue(hstring(rec.grant.repository)));
    j.Insert(L"binding_id", Val::CreateStringValue(hstring(rec.grant.binding)));
    j.Insert(L"workspace", Val::CreateStringValue(hstring(rec.workspace.wstring())));
    j.Insert(L"state", Val::CreateStringValue(hstring(rec.state.wstring())));
    j.Insert(L"repository", Val::CreateStringValue(hstring(rec.repository.wstring())));
    j.Insert(L"storage",Val::CreateStringValue(hstring(rec.storage.wstring())));j.Insert(L"processor_family",Val::CreateStringValue(L"cloudsync"));
    j.Insert(L"control_root", Val::CreateStringValue(hstring(rec.controlRoot.wstring())));
    j.Insert(L"workspace_file_id", Val::CreateStringValue(hstring(rec.grant.workspace_id)));
    j.Insert(L"state_file_id", Val::CreateStringValue(hstring(rec.grant.state_id)));
    j.Insert(L"repository_file_id", Val::CreateStringValue(hstring(rec.grant.repository_id)));
    j.Insert(L"state_lock_file_id", Val::CreateStringValue(hstring(rec.grant.state_lock_id)));
    j.Insert(L"public_file_id", Val::CreateStringValue(hstring(rec.grant.public_id)));
    j.Insert(L"public_digest", Val::CreateStringValue(hstring(rec.grant.public_digest)));
    j.Insert(L"profile_file_id", Val::CreateStringValue(hstring(rec.grant.profile_id)));
    j.Insert(L"profile_digest", Val::CreateStringValue(hstring(rec.grant.profile_digest)));
    j.Insert(L"selection_digest", Val::CreateStringValue(hstring(rec.grant.selection_digest)));
    j.Insert(L"selected_revision", Val::CreateNumberValue(static_cast<double>(rec.grant.revision)));
    j.Insert(L"target_bytes", Val::CreateNumberValue(static_cast<double>(rec.targetBytes)));
    j.Insert(L"compression", Val::CreateStringValue(hstring(rec.compression)));
    j.Insert(L"content_crypt", Val::CreateBooleanValue(rec.contentCrypt));
    j.Insert(L"interval_ms", Val::CreateNumberValue(static_cast<double>(rec.intervalMs)));
    j.Insert(L"folder_rules", Val::CreateStringValue(hstring(rec.folderRules)));
    return std::wstring(j.Stringify());
}

static PackedM2SavedRecord packed_m2_parse_record(std::wstring const& raw, std::wstring const& expectedProfile) {
    using Json = Windows::Data::Json::JsonObject;
    auto j = Json::Parse(hstring(raw));
    if (j.GetNamedNumber(L"schema") != 1 || j.GetNamedString(L"mode") != L"managed_packed_marker2_v1") {
        throw std::runtime_error("Invalid marker2 desktop record schema");
    }
    PackedM2SavedRecord rec;
    rec.submode = std::wstring(j.GetNamedString(L"submode", L"desktop"));
    rec.grant.profile = std::wstring(j.GetNamedString(L"profile"));
    rec.grant.repository = std::wstring(j.GetNamedString(L"repository_id"));
    rec.grant.binding = std::wstring(j.GetNamedString(L"binding_id"));
    rec.workspace = std::wstring(j.GetNamedString(L"workspace"));
    rec.state = std::wstring(j.GetNamedString(L"state"));
    rec.repository = std::wstring(j.GetNamedString(L"repository"));
    if(j.GetNamedString(L"processor_family")!=L"cloudsync")throw std::runtime_error("Invalid marker2 processor family");rec.storage=std::wstring(j.GetNamedString(L"storage"));
    rec.controlRoot = std::wstring(j.GetNamedString(L"control_root", L""));
    rec.grant.workspace_id = std::wstring(j.GetNamedString(L"workspace_file_id"));
    rec.grant.state_id = std::wstring(j.GetNamedString(L"state_file_id"));
    rec.grant.repository_id = std::wstring(j.GetNamedString(L"repository_file_id"));
    rec.grant.state_lock_id = std::wstring(j.GetNamedString(L"state_lock_file_id"));
    rec.grant.public_id = std::wstring(j.GetNamedString(L"public_file_id"));
    rec.grant.public_digest = std::wstring(j.GetNamedString(L"public_digest"));
    rec.grant.profile_id = std::wstring(j.GetNamedString(L"profile_file_id"));
    rec.grant.profile_digest = std::wstring(j.GetNamedString(L"profile_digest"));
    rec.grant.selection_digest = std::wstring(j.GetNamedString(L"selection_digest"));
    rec.grant.revision = static_cast<unsigned>(j.GetNamedNumber(L"selected_revision", 1));
    rec.targetBytes = static_cast<uint64_t>(j.GetNamedNumber(L"target_bytes", 16.0 * 1024.0 * 1024.0));
    rec.compression = std::wstring(j.GetNamedString(L"compression", L"zstd"));
    rec.contentCrypt = j.GetNamedBoolean(L"content_crypt");
    rec.intervalMs = static_cast<uint64_t>(j.GetNamedNumber(L"interval_ms", 5000.0));
    rec.folderRules = std::wstring(j.GetNamedString(L"folder_rules", L""));
    if (rec.grant.profile != expectedProfile || !managed_packed_master_grant::valid(rec.grant) ||
        !managed_local_manual::valid_path_text(rec.workspace) ||
        !managed_local_manual::valid_path_text(rec.state) ||
        !managed_local_manual::valid_path_text(rec.repository)||!managed_local_manual::valid_path_text(rec.storage)) {
        throw std::runtime_error("Marker2 desktop record binding invalid");
    }
    return rec;
}

bool packed_m2_dirs_intact(PackedM2SavedRecord const& rec) const {
    managed_local_manual::Record owner;owner.profileId=rec.grant.profile;owner.workspace=rec.workspace;owner.repository=rec.repository;owner.state=rec.state;owner.storage=rec.storage;
    if(!managed_local_manual::owner_config_matches(owner,false))return false;
    auto okDir = [](fs::path const& p) {
        if (p.empty()) return false;
        auto attrs = GetFileAttributesW(p.c_str());
        return attrs != INVALID_FILE_ATTRIBUTES &&
               (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0 &&
               (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0;
    };
    if (!okDir(rec.workspace) || !okDir(rec.state) || !okDir(rec.repository)) {
        return false;
    }
    if (rec.submode == L"desktop" && !okDir(rec.controlRoot)) {
        return false;
    }
    return !profile_is_managed_manual(profileId);
}

void packed_m2_store_new_profile(
    PackedM2SavedRecord const& rec,
    std::wstring const& enteredMaster,
    managed_packed_master_grant::ReviewFacts const& facts)
{
    if (profile_exists(profileId) || profile_is_managed_manual(profileId)) {
        throw std::runtime_error("Profile already exists or conflicts with V1");
    }
    auto sealedGrant = managed_packed_master_grant::protect_explicit(enteredMaster, rec.grant, facts);
    auto recordJson = packed_m2_serialize_record(rec);
    HKEY key{};
    DWORD disp = 0;
    auto st = RegCreateKeyExW(
        HKEY_CURRENT_USER,
        profile_key(profileId).c_str(),
        0,
        nullptr,
        0,
        KEY_QUERY_VALUE | KEY_SET_VALUE,
        nullptr,
        &key,
        &disp);
    if (st != ERROR_SUCCESS) {
        throw std::runtime_error("Cannot create marker2 profile key");
    }
    struct Guard { HKEY k; ~Guard() { RegCloseKey(k); } } guard{key};
    if (disp != REG_CREATED_NEW_KEY) {
        throw std::runtime_error("Marker2 profile name already in use");
    }
    if (RegSetValueExW(
            key,
            packedM2GrantValueName,
            0,
            REG_BINARY,
            sealedGrant.data(),
            static_cast<DWORD>(sealedGrant.size())) != ERROR_SUCCESS) {
        throw std::runtime_error("Cannot save marker2 DPAPI grant");
    }
    if (RegSetValueExW(
            key,
            packedM2RecordValueName,
            0,
            REG_SZ,
            reinterpret_cast<BYTE const*>(recordJson.c_str()),
            static_cast<DWORD>((recordJson.size() + 1) * sizeof(wchar_t))) != ERROR_SUCCESS) {
        RegDeleteValueW(key, packedM2GrantValueName);
        throw std::runtime_error("Cannot save marker2 profile record");
    }
    create_workspace_desktop_entry_best_effort(profileId);
}

PackedM2ExecOutput packed_m2_invoke_cli(
    fs::path const& stateDir,
    std::wstring const& subcommandArgs,
    std::wstring_view masterSecret,
    bool detachedBackgroundDaemon = false,
    DWORD timeoutMs = 120000,
    PackedM2SavedRecord const* owner = nullptr,bool enroll=false)
{
    PackedM2ExecOutput out;
    auto exe = executable_dir() / L"cloudsync.exe";
    if (!fs::is_regular_file(exe)) {
        out.diag = L"companion-cloudsync-missing";
        return out;
    }
    std::wstring args;
    if(!owner){
        if(subcommandArgs!=L"desktop-capabilities"||!masterSecret.empty()||enroll){out.diag=L"managed-owner-binding-required";return out;}
        args=L"managed-packed-data desktop-capabilities";
    }else{
        managed_local_manual::Record check;check.profileId=owner->grant.profile;check.workspace=owner->workspace;check.repository=owner->repository;check.state=owner->state;check.storage=owner->storage;
        if(!managed_local_manual::owner_config_matches(check,enroll)||stateDir!=owner->state){out.diag=L"managed-owner-binding-mismatch";return out;}
        args=L"--desktop-profile "+quote(check.profileId)+L" --processor-family cloudsync"+(enroll?std::wstring(L" --enroll-processor-family"):L"")+
            L" managed-packed-data --root "+quote(check.workspace.wstring())+L" --state "+quote(check.state.wstring())+L" --storage "+quote(check.storage.wstring())+L" "+subcommandArgs;
    }
    decision_process::Environment env(child_environment(owner?owner->storage.wstring():L""), {}, masterSecret);
    if (env.block.empty() || args.find(L'\0') != std::wstring::npos) {
        out.diag = L"invalid-child-environment";
        return out;
    }
    if (detachedBackgroundDaemon) {
        auto cmd = quote(exe.wstring()) + L" " + args;
        PROCESS_INFORMATION pi{};
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        si.dwFlags = STARTF_FORCEOFFFEEDBACK;
        BOOL started = CreateProcessW(
            exe.c_str(),
            cmd.data(),
            nullptr,
            nullptr,
            FALSE,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            env.block.data(),
            exe.parent_path().c_str(),
            &si,
            &pi);
        DWORD err = started ? 0 : GetLastError();
        if (started) {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            out.ok = true;
            out.exitCode = 0;
        } else {
            out.diag = L"daemon-spawn-error-" + std::to_wstring(err);
        }
        return out;
    }

    // Keep the daemon launch separate. Short commands use the same admitted
    // IOCP runner as the other desktop calls. Never retry an interrupted write.
    const bool readOnly = subcommandArgs == L"desktop-capabilities" ||
        subcommandArgs == L"desktop-status" || subcommandArgs == L"ordinary-status" ||
        subcommandArgs == L"enrollment-review";
    decision_process::Capture capture(exe, args, env, timeoutMs, 4u * 1024u * 1024u, readOnly, nullptr);
    auto& result = capture.result;
    out.diag = capture.transport_error();
    if (!out.diag.empty()) return out;
    out.exitCode = result.exit_code;
    out.ok = result.exit_code == 0;
    if (!out.ok) {
        out.diag = widen_text(result.stderr_bytes.empty() ? result.stdout_bytes : result.stderr_bytes);
        if (out.diag.size() > 360) out.diag = out.diag.substr(0, 360) + L"…";
    }
    // CLI intentionally prints authenticated HOLD/unknown receipts to stdout
    // with nonzero exit. Preserve them, without converting exit failure to OK.
    out.rawJson=std::move(result.stdout_bytes);
    return out;
}

PackedM2ExecOutput packed_m2_invoke_cli(PackedM2SavedRecord const& owner,std::wstring const& subcommandArgs,std::wstring_view masterSecret,bool detachedBackgroundDaemon=false,DWORD timeoutMs=120000,bool enroll=false){
    return packed_m2_invoke_cli(owner.state,subcommandArgs,masterSecret,detachedBackgroundDaemon,timeoutMs,&owner,enroll);
}

bool packed_m2_with_authenticated_master(
    PackedM2SavedRecord const& rec,
    std::function<bool(std::wstring_view)> const& fn)
{
    if (!packed_m2_dirs_intact(rec)) {
        return false;
    }
    if (packedM2ReauthBox && !packedM2ReauthBox.Password().empty()) {
        std::wstring entered(packedM2ReauthBox.Password());
        packedM2ReauthBox.Password(L"");
        managed_master_cache::Wipe wipe{entered};
        return fn(entered);
    }
    DWORD bytes = 0;
    if (RegGetValueW(
            HKEY_CURRENT_USER,
            settingsKey,
            packedM2GrantValueName,
            RRF_RT_REG_BINARY,
            nullptr,
            nullptr,
            &bytes) != ERROR_SUCCESS ||
        !bytes || bytes > 131072) {
        return false;
    }
    std::vector<BYTE> sealed(bytes);
    if (RegGetValueW(
            HKEY_CURRENT_USER,
            settingsKey,
            packedM2GrantValueName,
            RRF_RT_REG_BINARY,
            nullptr,
            sealed.data(),
            &bytes) != ERROR_SUCCESS) {
        return false;
    }
    managed_packed_master_grant::ReviewFacts facts{
        true,
        fs::is_regular_file(executable_dir() / L"cloudsync.exe"),
        true,
        packed_m2_dirs_intact(rec),
        true,
        true,
        !profile_is_managed_manual(profileId)
    };
    return managed_packed_master_grant::with_master(
        sealed,
        rec.grant,
        facts,
        [this, &rec] { return packed_m2_dirs_intact(rec); },
        fn);
}

std::wstring packed_m2_window_title() {
    return auxiliary_workspace_caption() + L" — " +
           (ui::chinese() ? L"Data Pack (marker2) 持续聚合同步" : L"Data Pack (marker2) Continuous Sync");
}

void packed_m2_tray_update(int iconIdx, std::wstring const& tipSuffix) {
    if (iconIdx < 0 || iconIdx >= state_icon_count) iconIdx = state_offline;
    // The Marker2 status surface uses the same full window cloud as the
    // ordinary sync agent, even if the system has not registered its tray yet.
    apply_taskbar_state_icon(iconIdx);
    if (!packedM2TrayRegistered || !packedM2TrayHwnd) return;
    if (packedM2TrayIconState != iconIdx) {
        auto next = make_cloud_icon(iconIdx);
        if (next) {
            if (packedM2TrayHicon) DestroyIcon(packedM2TrayHicon);
            packedM2TrayHicon = next;
            packedM2TrayIconState = iconIdx;
        }
    }
    NOTIFYICONDATAW n{};
    n.cbSize = sizeof(n);
    n.hWnd = packedM2TrayHwnd;
    n.uID = 2;
    n.uFlags = NIF_TIP | NIF_SHOWTIP | NIF_ICON;
    n.hIcon = packedM2TrayHicon;
    std::wstring tip = L"CloudSync Marker2 [" + profileId + L"] — " + tipSuffix;
    wcsncpy_s(n.szTip, tip.c_str(), _TRUNCATE);
    Shell_NotifyIconW(NIM_MODIFY, &n);
}

void packed_m2_tray_destroy() {
    if (packedM2TrayRegistered && packedM2TrayHwnd) {
        NOTIFYICONDATAW n{};
        n.cbSize = sizeof(n);
        n.hWnd = packedM2TrayHwnd;
        n.uID = 2;
        Shell_NotifyIconW(NIM_DELETE, &n);
        packedM2TrayRegistered = false;
    }
    if (packedM2TrayHicon) {
        DestroyIcon(packedM2TrayHicon);
        packedM2TrayHicon = nullptr;
    }
    if (packedM2TrayHwnd) {
        DestroyWindow(packedM2TrayHwnd);
        packedM2TrayHwnd = nullptr;
    }
}

void packed_m2_tray_show_menu() {
    if (!packedM2TrayHwnd) return;
    HMENU menu = CreatePopupMenu();
    if (!menu) return;
    struct MenuGuard { HMENU m; ~MenuGuard() { DestroyMenu(m); } } guard{menu};
    AppendMenuW(menu, MF_STRING, 1001, packed_m2_tr(L"Open Marker2 Control Center", L"打开 Marker2 控制台").c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    const bool isDesktop = packedM2Record && packedM2Record->submode == L"desktop";
    UINT wakeFlags = (!packedM2Busy && !packedM2StickyStop && isDesktop && (packedM2CurrentPhase == L"running" || packedM2CurrentPhase == L"ready")) ? MF_STRING : (MF_STRING | MF_GRAYED);
    UINT pauseFlags = (!packedM2Busy && !packedM2StickyStop && (isDesktop ? (packedM2CurrentPhase == L"running" || packedM2CurrentPhase == L"ready") : (packedM2CurrentPhase == L"wake_queued"))) ? MF_STRING : (MF_STRING | MF_GRAYED);
    UINT resumeFlags = (!packedM2Busy && !packedM2StickyStop && (isDesktop ? (packedM2CurrentPhase == L"paused" || packedM2CurrentPhase == L"pause_requested") : (packedM2CurrentPhase == L"paused"))) ? MF_STRING : (MF_STRING | MF_GRAYED);
    UINT stopFlags = (!packedM2Busy && !packedM2StickyStop && (isDesktop ? (packedM2CurrentPhase != L"stopped") : (packedM2CurrentPhase == L"wake_queued" || packedM2CurrentPhase == L"paused"))) ? MF_STRING : (MF_STRING | MF_GRAYED);
    AppendMenuW(menu, wakeFlags, 1002, packed_m2_tr(L"Wake / Sync Now", L"立即唤醒同步").c_str());
    AppendMenuW(menu, pauseFlags, 1003, packed_m2_tr(L"Pause Continuous Sync", L"暂停持续同步").c_str());
    AppendMenuW(menu, resumeFlags, 1004, packed_m2_tr(L"Resume Continuous Sync", L"恢复持续同步").c_str());
    AppendMenuW(menu, stopFlags, 1005, packed_m2_tr(L"Stop Task (Sticky, No Auto-Restart)", L"停止任务（粘滞，禁止隐式重启）").c_str());
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, 1006, packed_m2_tr(L"Open Workspace Folder", L"打开工作目录").c_str());
    AppendMenuW(menu, MF_STRING, 1007, packed_m2_tr(L"Close Window", L"关闭控制台窗口").c_str());

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(packedM2TrayHwnd);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON, pt.x, pt.y, 0, packedM2TrayHwnd, nullptr);
    PostMessageW(packedM2TrayHwnd, WM_NULL, 0, 0);
    if (cmd == 1001) {
        if (settings) {
            ShowWindow(hwnd(settings), SW_RESTORE);
            SetForegroundWindow(hwnd(settings));
        }
    } else if (cmd == 1002) {
        packed_m2_trigger_control(L"wake");
    } else if (cmd == 1003) {
        packed_m2_trigger_control(L"pause");
    } else if (cmd == 1004) {
        packed_m2_trigger_control(L"resume");
    } else if (cmd == 1005) {
        packed_m2_trigger_control(L"stop");
    } else if (cmd == 1006) {
        if (packedM2Record) {
            ShellExecuteW(nullptr, L"open", packedM2Record->workspace.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        }
    } else if (cmd == 1007) {
        if (settings && !packedM2Busy) settings.Close();
    }
}

static LRESULT CALLBACK packed_m2_tray_wndproc(HWND h, UINT msg, WPARAM w, LPARAM l) {
    if (msg == WM_NCCREATE) {
        SetWindowLongPtrW(
            h,
            GWLP_USERDATA,
            reinterpret_cast<LONG_PTR>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams));
    }
    auto self = reinterpret_cast<App*>(GetWindowLongPtrW(h, GWLP_USERDATA));
    if (self) {
        if (self->packedM2TaskbarCreatedMsg && msg == self->packedM2TaskbarCreatedMsg) {
            self->packedM2TrayRegistered = false;
            self->packed_m2_ensure_tray();
            return 0;
        }
        if (msg == packedM2TrayCallbackMsg) {
            auto ev = LOWORD(l);
            if (ev == WM_CONTEXTMENU) {
                self->safe([self] { self->packed_m2_tray_show_menu(); });
                return 0;
            }
            if (ev == NIN_SELECT || ev == NIN_KEYSELECT) {
                self->safe([self] {
                    if (self->settings) {
                        ShowWindow(hwnd(self->settings), SW_RESTORE);
                        SetForegroundWindow(hwnd(self->settings));
                    }
                });
                return 0;
            }
        }
    }
    return DefWindowProcW(h, msg, w, l);
}

void packed_m2_ensure_tray() {
    if (packedM2TrayRegistered && packedM2TrayHwnd) return;
    if (!packedM2TaskbarCreatedMsg) {
        packedM2TaskbarCreatedMsg = RegisterWindowMessageW(L"TaskbarCreated");
    }
    WNDCLASSW wc{};
    wc.lpfnWndProc = packed_m2_tray_wndproc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.lpszClassName = packedM2TrayClassName;
    RegisterClassW(&wc);
    if (!packedM2TrayHwnd) {
        packedM2TrayHwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW,
            packedM2TrayClassName,
            (L"CloudSync.Marker2." + profileId).c_str(),
            WS_OVERLAPPED,
            0, 0, 0, 0,
            nullptr, nullptr, wc.hInstance, this);
    }
    if (!packedM2TrayHwnd) return;
    if (!packedM2TrayHicon) packedM2TrayHicon = make_cloud_icon(state_offline);
    NOTIFYICONDATAW n{};
    n.cbSize = sizeof(n);
    n.hWnd = packedM2TrayHwnd;
    n.uID = 2;
    n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
    n.uCallbackMessage = packedM2TrayCallbackMsg;
    n.hIcon = packedM2TrayHicon;
    std::wstring initTip = L"CloudSync Marker2 [" + profileId + L"]";
    wcsncpy_s(n.szTip, initTip.c_str(), _TRUNCATE);
    packedM2TrayRegistered = Shell_NotifyIconW(NIM_ADD, &n) != FALSE;
    if (packedM2TrayRegistered) {
        n.uVersion = NOTIFYICON_VERSION_4;
        Shell_NotifyIconW(NIM_SETVERSION, &n);
    }
}

void packed_m2_set_busy(bool busy) {
    packedM2Busy = busy;
    if (packedM2Progress) {
        packedM2Progress.Visibility(busy ? Visibility::Visible : Visibility::Collapsed);
    }
    if (packedM2SubmitBtn) packedM2SubmitBtn.IsEnabled(!busy);
    if (packedM2ReauthBox) packedM2ReauthBox.IsEnabled(!busy);
    packed_m2_update_button_states();
}

void packed_m2_update_button_states() {
    bool idle = !packedM2Busy;
    bool isDesktop = packedM2Record && packedM2Record->submode == L"desktop";
    if (packedM2RefreshBtn) packedM2RefreshBtn.IsEnabled(idle);
    if(isDesktop&&packedM2ControlOnly){
        auto const& p=packedM2CurrentPhase;
        if(packedM2EnableBtn)packedM2EnableBtn.IsEnabled(idle&&!packedM2ActiveOwner&&!packedM2DaemonAlive&&(p==L"ready"||p==L"stopped"));
        if(packedM2WakeBtn)packedM2WakeBtn.IsEnabled(idle&&(p==L"running"||p==L"ready"));
        if(packedM2PauseBtn)packedM2PauseBtn.IsEnabled(idle&&(p==L"running"||p==L"ready"));
        if(packedM2ResumeBtn)packedM2ResumeBtn.IsEnabled(idle&&(p==L"paused"||p==L"pause_requested"));
        if(packedM2StopBtn)packedM2StopBtn.IsEnabled(idle&&(p==L"running"||p==L"ready"||p==L"paused"||p==L"pause_requested"));
        if(packedM2ColdReadBtn)packedM2ColdReadBtn.IsEnabled(false);
        if(packedM2RecoverMissingBtn)packedM2RecoverMissingBtn.IsEnabled(false);
        if(packedM2ConfirmDeleteBtn)packedM2ConfirmDeleteBtn.IsEnabled(false);
        if(packedM2ApproveMoveBtn)packedM2ApproveMoveBtn.IsEnabled(false);
        if(packedM2ReconcileHeadBtn)packedM2ReconcileHeadBtn.IsEnabled(false);
        if(packedM2RestoreTombBtn)packedM2RestoreTombBtn.IsEnabled(false);
        return;
    }
    if (!isDesktop) {
        if (packedM2EnableBtn) packedM2EnableBtn.IsEnabled(false);
        if (packedM2WakeBtn) packedM2WakeBtn.IsEnabled(false);
        if (packedM2PauseBtn) packedM2PauseBtn.IsEnabled(idle && packedM2CurrentPhase == L"wake_queued");
        if (packedM2ResumeBtn) packedM2ResumeBtn.IsEnabled(idle && !packedM2StickyStop && packedM2CurrentPhase == L"paused");
        if (packedM2StopBtn) packedM2StopBtn.IsEnabled(idle && !packedM2StickyStop && (packedM2CurrentPhase == L"wake_queued" || packedM2CurrentPhase == L"paused"));
        if (packedM2ColdReadBtn) packedM2ColdReadBtn.IsEnabled(false);
        if (packedM2RecoverMissingBtn) packedM2RecoverMissingBtn.IsEnabled(false);
        if (packedM2ConfirmDeleteBtn) packedM2ConfirmDeleteBtn.IsEnabled(false);
        if (packedM2ApproveMoveBtn) packedM2ApproveMoveBtn.IsEnabled(false);
        if (packedM2ReconcileHeadBtn) packedM2ReconcileHeadBtn.IsEnabled(false);
        if (packedM2RestoreTombBtn) packedM2RestoreTombBtn.IsEnabled(false);
        return;
    }
    bool canEnable = idle && (packedM2CurrentPhase == L"ready" || packedM2CurrentPhase == L"stopped" || (!packedM2DaemonAlive && packedM2CurrentPhase == L"running"));
    bool canWake = idle && !packedM2StickyStop && (packedM2CurrentPhase == L"running" || packedM2CurrentPhase == L"ready");
    bool canPause = idle && !packedM2StickyStop && (packedM2CurrentPhase == L"running" || packedM2CurrentPhase == L"ready");
    bool canResume = idle && !packedM2StickyStop && (packedM2CurrentPhase == L"paused" || packedM2CurrentPhase == L"pause_requested");
    bool canStop = idle && !packedM2StickyStop && packedM2CurrentPhase != L"stopped";

    if (packedM2EnableBtn) packedM2EnableBtn.IsEnabled(canEnable);
    if (packedM2WakeBtn) packedM2WakeBtn.IsEnabled(canWake);
    if (packedM2PauseBtn) packedM2PauseBtn.IsEnabled(canPause);
    if (packedM2ResumeBtn) packedM2ResumeBtn.IsEnabled(canResume);
    if (packedM2StopBtn) packedM2StopBtn.IsEnabled(canStop);

    bool hasLiveSel = packedM2LiveList && packedM2LiveList.SelectedIndex() >= 0;
    const int issueIdx = packedM2IssueList ? packedM2IssueList.SelectedIndex() : -1;
    std::wstring selectedIssueKind;
    if (issueIdx >= 0 && static_cast<size_t>(issueIdx) < packedM2IssueKinds.size()) {
        selectedIssueKind = packedM2IssueKinds[static_cast<size_t>(issueIdx)];
    }
    bool hasTombSel = packedM2TombstoneList && packedM2TombstoneList.SelectedIndex() >= 0;
    if (packedM2ColdReadBtn) packedM2ColdReadBtn.IsEnabled(idle && hasLiveSel);
    if (packedM2RecoverMissingBtn) packedM2RecoverMissingBtn.IsEnabled(idle && selectedIssueKind == L"missing_source_delete_hold");
    if (packedM2ConfirmDeleteBtn) packedM2ConfirmDeleteBtn.IsEnabled(idle && selectedIssueKind == L"missing_source_delete_hold");
    if (packedM2ApproveMoveBtn) packedM2ApproveMoveBtn.IsEnabled(idle && selectedIssueKind == L"cross_scope_move_pending");
    if (packedM2ReconcileHeadBtn) packedM2ReconcileHeadBtn.IsEnabled(idle && (packedM2CurrentPhase == L"hold" || selectedIssueKind == L"head"));
    if (packedM2RestoreTombBtn) packedM2RestoreTombBtn.IsEnabled(idle && hasTombSel);
}

static std::wstring packed_m2_format_epoch_ms(uint64_t ms) {
    if (!ms) return L"—";
    std::time_t sec = static_cast<std::time_t>(ms / 1000ull);
    std::tm localTm{};
    if (localtime_s(&localTm, &sec) != 0) return std::to_wstring(ms);
    wchar_t buf[64]{};
    wcsftime(buf, 64, L"%H:%M:%S", &localTm);
    return std::wstring(buf);
}

// Exact 08 CLI receipt contract. Missing/null fields must never become
// assertions that the owner stopped or that the catalog is empty.
struct PackedM2ControlReceipt{
    bool valid=false,active=false,full=false,applied=false,observed=false,held=false,daemon=false,daemonKnown=false;
    std::wstring phase=L"unavailable",operation;
};
static PackedM2ControlReceipt packed_m2_receipt(Windows::Data::Json::JsonObject const& j){
    PackedM2ControlReceipt r;
    using T=Windows::Data::Json::JsonValueType;
    auto str=[&](wchar_t const* key)->std::wstring{
        if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=T::String)return {};
        return std::wstring(j.GetNamedString(key));
    };
    auto boolean=[&](wchar_t const* key)->std::optional<bool>{
        if(!j.HasKey(key)||j.GetNamedValue(key).ValueType()!=T::Boolean)return {};
        return j.GetNamedBoolean(key);
    };
    auto number=[&](wchar_t const* key){return j.HasKey(key)&&j.GetNamedValue(key).ValueType()==T::Number;};
    if(!number(L"schema")||j.GetNamedNumber(L"schema")!=1||str(L"mode")!=L"marker2_desktop_status")return r;
    const auto catalog=boolean(L"catalog_observed"),control=boolean(L"control_observed");
    if(!catalog||!control)return r;
    auto kind=str(L"status"),outcome=str(L"operation_outcome");
    r.active=kind.rfind(L"active_owner_control_",0)==0;
    r.operation=str(L"operation");
    r.held=boolean(L"terminal_hold").value_or(false);
    const auto phase=str(L"phase"),controlPhase=str(L"control_phase");
    const bool known=phase==L"ready"||phase==L"running"||phase==L"paused"||phase==L"pause_requested"||
        phase==L"stop_requested"||phase==L"stopped"||phase==L"finished"||phase==L"hold";
    if(r.active){
        if(*catalog||boolean(L"retry_permitted")!=std::optional<bool>{false}||!boolean(L"terminal_hold"))return r;
        if(r.held){
            // A held response may include an observed earlier stamp; it is
            // not usable for another mutation without a new status request.
            r.valid=(kind==L"active_owner_control_held"&&outcome==L"held_before_attempt")||
                (kind==L"active_owner_control_unknown_hold"&&outcome==L"unknown_after_dispatch");
            return r;
        }
        auto proof=str(L"control_proof");
        const bool proofOk=proof.size()==64&&std::all_of(proof.begin(),proof.end(),[](wchar_t x){
            return (x>=L'0'&&x<=L'9')||(x>=L'a'&&x<=L'f');})&&proof.find_first_not_of(L'0')!=std::wstring::npos;
        if(!*control||!known||phase!=controlPhase||!number(L"epoch")||j.GetNamedNumber(L"epoch")<=0||
           !number(L"control_sequence")||!proofOk)return r;
        r.observed=kind==L"active_owner_control_observed"&&outcome==L"observed"&&r.operation==L"status";
        r.applied=kind==L"active_owner_control_applied"&&outcome==L"applied"&&
            (r.operation==L"wake"||r.operation==L"pause"||r.operation==L"resume"||r.operation==L"stop");
        r.valid=r.observed||r.applied;
        r.daemon=r.valid;r.daemonKnown=r.valid;
    }else{
        if(!*control||!known||!number(L"epoch")||!number(L"control_sequence"))return r;
        const auto daemon=boolean(L"daemon_alive");r.daemonKnown=daemon.has_value();r.daemon=daemon.value_or(false);
        if(kind==L"idle_owner_control_applied"){
            r.applied=!*catalog&&outcome==L"applied"&&boolean(L"terminal_hold")==std::optional<bool>{false}&&
                boolean(L"retry_permitted")==std::optional<bool>{false}&&
                (r.operation==L"enable"||r.operation==L"wake"||r.operation==L"pause"||r.operation==L"resume"||r.operation==L"stop");
            r.valid=r.applied;
        }else if(kind.empty()){r.valid=true;r.observed=true;r.full=*catalog;}
    }
    if(r.valid)r.phase=phase;
    return r;
}
static PackedM2ControlReceipt packed_m2_receipt(std::string const& raw){
    try{return packed_m2_receipt(Windows::Data::Json::JsonObject::Parse(to_hstring(raw)));}
    catch(...){return {};}
}
void packed_m2_apply_status_json(std::string const& rawJson) {
    using Json = Windows::Data::Json::JsonObject;
    using JVal = Windows::Data::Json::JsonValueType;
    if (!packedM2Record) return;
    auto j = Json::Parse(to_hstring(rawJson));

    if(packedM2Record->submode==L"desktop"){
        const auto r=packed_m2_receipt(j);
        packedM2ControlOnly=true;
        packedM2ActiveOwner=r.active;
        if(!r.valid||!r.full){
            packedM2CurrentPhase=r.valid&&!r.held?r.phase:L"unavailable";
            packedM2DaemonAlive=r.valid&&r.daemonKnown&&r.daemon;
            packedM2PauseConfirmed=packedM2CurrentPhase==L"paused";
            packedM2StickyStop=packedM2CurrentPhase==L"stopped";
            auto label=packedM2CurrentPhase!=L"unavailable"?
                packed_m2_tr(L"Authenticated control phase: ",L"已认证控制阶段：")+packedM2CurrentPhase:
                packed_m2_tr(L"Control held or unconfirmed",L"控制挂起或未确认");
            if(packedM2PhaseText)packedM2PhaseText.Text(hstring(label));
            if(packedM2DaemonText)packedM2DaemonText.Text(hstring(packed_m2_tr(
                L"Control ledger only; full catalog not observed",L"仅控制账本；未核验完整 Catalog")));
            if(packedM2WakeText)packedM2WakeText.Text(hstring(packed_m2_tr(L"Schedule details not refreshed",L"本次未刷新调度详情")));
            if(packedM2GenText)packedM2GenText.Text(hstring(packed_m2_tr(
                L"Catalog not observed; previous entries are stale",L"本次未核验 Catalog；旧条目保留但已过期")));
            packed_m2_tray_update(packedM2CurrentPhase==L"unavailable"?state_error:
                packedM2PauseConfirmed?state_paused:packedM2StickyStop?state_offline:
                packedM2CurrentPhase==L"hold"?state_error:packedM2CurrentPhase==L"running"?state_syncing:state_offline,label);
            packed_m2_update_button_states();return;
        }
    }else{packedM2ControlOnly=false;packedM2ActiveOwner=false;}

    if (packedM2Record->submode != L"desktop") {
        auto st = std::wstring(j.GetNamedString(L"status", L"unavailable"));
        packedM2CurrentPhase = st;
        packedM2StickyStop = (st == L"stopped");
        packedM2PauseConfirmed = (st == L"paused");
        if (packedM2PhaseText) {
            packedM2PhaseText.Text(hstring(packed_m2_tr(L"Enrolled Batch Idle State: ", L"已接入批次空闲控制状态：") + st));
        }
        packed_m2_tray_update(packedM2StickyStop ? state_offline : packedM2PauseConfirmed ? state_paused : state_synced, st);
        packed_m2_update_button_states();
        return;
    }

    managed_packed_desktop_route::VerifiedDesktopOwnerFacts ownerFacts{
        fs::is_regular_file(executable_dir() / L"cloudsync.exe"),
        packed_marker2_presence(profileId) == managed_packed_desktop_route::RecordPresence::present,
        true,
        !packedM2Record->controlRoot.empty(),
        !profile_is_managed_manual(profileId) && !j.GetNamedBoolean(L"ordinary_v1_activated", false)
    };
    auto rawPhase = std::wstring(j.GetNamedString(L"phase", L"unavailable"));
    auto classified = managed_packed_desktop_route::classify_desktop_phase(ownerFacts, rawPhase);
    packedM2CurrentPhase = (classified == managed_packed_desktop_route::DesktopPhase::unavailable) ? L"unavailable" : rawPhase;
    packedM2DaemonAlive = j.GetNamedBoolean(L"daemon_alive", false);
    packedM2PauseConfirmed = j.GetNamedBoolean(L"pause_confirmed", false);
    packedM2StickyStop = j.GetNamedBoolean(L"sticky_stop", false);

    uint64_t intervalMs = static_cast<uint64_t>(j.GetNamedNumber(L"interval_ms", 5000.0));
    uint64_t lastWakeMs = (j.HasKey(L"last_wake_at_ms") && j.GetNamedValue(L"last_wake_at_ms").ValueType() == JVal::Number)
        ? static_cast<uint64_t>(j.GetNamedNumber(L"last_wake_at_ms")) : 0;
    uint64_t nextWakeMs = (j.HasKey(L"next_wake_at_ms") && j.GetNamedValue(L"next_wake_at_ms").ValueType() == JVal::Number)
        ? static_cast<uint64_t>(j.GetNamedNumber(L"next_wake_at_ms")) : 0;
    uint64_t activePid = (j.HasKey(L"active_pid") && j.GetNamedValue(L"active_pid").ValueType() == JVal::Number)
        ? static_cast<uint64_t>(j.GetNamedNumber(L"active_pid")) : 0;
    auto lastPass = std::wstring(j.GetNamedString(L"last_pass_status", L"—"));

    uint64_t catGen = static_cast<uint64_t>(j.GetNamedNumber(L"catalog_generation", 0));
    uint64_t packGen = static_cast<uint64_t>(j.GetNamedNumber(L"pack_manifest_generation", 0));
    uint64_t packCount = static_cast<uint64_t>(j.GetNamedNumber(L"pack_count", 0));
    uint64_t liveCount = static_cast<uint64_t>(j.GetNamedNumber(L"live_files", 0));
    uint64_t tombCount = static_cast<uint64_t>(j.GetNamedNumber(L"tombstone_count", 0));
    auto singletons = j.GetNamedArray(L"pending_singletons");
    auto issues = j.GetNamedArray(L"issues");
    auto files = j.GetNamedArray(L"files");
    auto tombs = j.GetNamedArray(L"tombstones");

    std::wstring phaseLabel;
    int trayState = state_offline;
    if (classified == managed_packed_desktop_route::DesktopPhase::running) {
        phaseLabel = packed_m2_tr(L"RUNNING · Continuous Directory Data Pack Active", L"运行中 (Running) · 同目录小文件持续聚合同步已启用");
        trayState = issues.Size() > 0 ? state_conflict : state_synced;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::pause_requested) {
        phaseLabel = packed_m2_tr(L"PAUSE REQUESTED · Waiting for Active Pass Fence", L"暂停请求中 (PauseRequested) · 等待当前原子轮次自然收束");
        trayState = state_paused;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::paused) {
        phaseLabel = packed_m2_tr(L"PAUSED (CONFIRMED) · Schedule Held, Zero Pack Mutations", L"已确认暂停 (Paused · Confirmed) · 持续调度挂起，零后台写入");
        trayState = state_paused;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::stop_requested) {
        phaseLabel = packed_m2_tr(L"STOP REQUESTED · Draining Persistent Owner", L"停止请求中 (StopRequested) · 正在安全退出后台 Owner");
        trayState = state_offline;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::stopped) {
        phaseLabel = packed_m2_tr(L"STOPPED (STICKY) · Implicit Restart Forbidden", L"已停止 (Stopped · 粘滞锁定) · 严禁隐式重启，仅显式启用可恢复");
        trayState = state_offline;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::hold) {
        phaseLabel = packed_m2_tr(L"PROTECTIVE HOLD · Retained Commit Attempt Requires Review", L"保护性挂起 (HOLD) · 存在保留提交记录，需先对账确认");
        trayState = state_conflict;
    } else if (classified == managed_packed_desktop_route::DesktopPhase::ready) {
        phaseLabel = packed_m2_tr(L"READY (ENROLLED) · Explicit Enable Starts Owner", L"就绪待启用 (Ready) · 已完成认证登记，点击“启用”启动持续调度");
        trayState = state_offline;
    } else {
        phaseLabel = packed_m2_tr(L"UNAVAILABLE · Owner Proof Required", L"状态未确认 · 需要受保护认证 Owner");
        trayState = state_error;
    }

    if (packedM2PhaseText) packedM2PhaseText.Text(hstring(phaseLabel));
    if (packedM2DaemonText) {
        std::wstring dText = packedM2DaemonAlive
            ? (packed_m2_tr(L"Persistent Owner Daemon: ONLINE (PID ", L"单一持久后台 Owner：在线运行中 (PID ") + std::to_wstring(activePid) + packed_m2_tr(L") · Last pass: ", L") · 最近轮次：") + lastPass)
            : (packed_m2_tr(L"Persistent Owner Daemon: OFFLINE · Last pass: ", L"单一持久后台 Owner：未运行 · 最近轮次：") + lastPass);
        packedM2DaemonText.Text(hstring(dText));
    }
    if (packedM2WakeText) {
        std::wstring nextDesc;
        if (packedM2StickyStop || classified == managed_packed_desktop_route::DesktopPhase::stopped) {
            nextDesc = packed_m2_tr(L"Disarmed (Sticky Stop — never auto-restarts)", L"已解除（粘滞停止 — 绝不自动重启）");
        } else if (packedM2PauseConfirmed || classified == managed_packed_desktop_route::DesktopPhase::paused) {
            nextDesc = packed_m2_tr(L"Suspended (Confirmed Paused)", L"已挂起（已确认暂停）");
        } else if (nextWakeMs > 0) {
            auto nowEpoch = static_cast<uint64_t>(
                std::chrono::duration_cast<std::chrono::milliseconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count());
            uint64_t remSec = nextWakeMs > nowEpoch ? ((nextWakeMs - nowEpoch + 999) / 1000) : 0;
            nextDesc = packed_m2_format_epoch_ms(nextWakeMs) + L" (" + std::to_wstring(remSec) + L"s)";
        } else {
            nextDesc = packed_m2_tr(L"Awaiting daemon cycle", L"等待守护调度");
        }
        std::wstring wText = packed_m2_tr(L"Cadence: ", L"调度周期：") + std::to_wstring(intervalMs / 1000) +
                             packed_m2_tr(L"s  |  Last Wake: ", L" 秒  |  上次唤醒：") + packed_m2_format_epoch_ms(lastWakeMs) +
                             packed_m2_tr(L"  |  Next Wake: ", L"  |  下次唤醒：") + nextDesc;
        packedM2WakeText.Text(hstring(wText));
    }
    if (packedM2GenText) {
        std::wstring gText =
            packed_m2_tr(L"Catalog Gen: ", L"Catalog 代次：") + std::to_wstring(catGen) +
            packed_m2_tr(L"  |  Pack Manifest Gen: ", L"  |  Pack 清单代次：") + std::to_wstring(packGen) +
            packed_m2_tr(L"  |  Data Packs: ", L"  |  Data Pack 数：") + std::to_wstring(packCount) +
            packed_m2_tr(L"  |  Packed Live Files: ", L"  |  已入包活跃文件：") + std::to_wstring(liveCount) +
            packed_m2_tr(L"  |  Waiting Singletons: ", L"  |  待凑对单文件：") + std::to_wstring(singletons.Size()) +
            packed_m2_tr(L"  |  Conflicts/HOLDs: ", L"  |  冲突/HOLD：") + std::to_wstring(issues.Size()) +
            packed_m2_tr(L"  |  Tombstones: ", L"  |  历史墓碑：") + std::to_wstring(tombCount);
        packedM2GenText.Text(hstring(gText));
    }

    auto syncListIfChanged = [](ListView const& lv,
                                std::vector<std::pair<std::wstring, std::wstring>>& cache,
                                std::vector<std::pair<std::wstring, std::wstring>> const& next,
                                bool preserveSelection) {
        if (!lv) return;
        if (next == cache) return;
        std::wstring prevTag;
        const int prevSel = lv.SelectedIndex();
        if (preserveSelection && prevSel >= 0) {
            if (auto item = lv.SelectedItem().try_as<ListViewItem>(); item && item.Tag()) {
                prevTag = std::wstring(unbox_value<hstring>(item.Tag()));
            }
        }
        lv.Items().Clear();
        int restoredIdx = -1;
        for (size_t i = 0; i < next.size(); ++i) {
            lv.Items().Append(packed_m2_make_list_item(next[i].first, next[i].second));
            if (restoredIdx < 0 && !prevTag.empty() && next[i].second == prevTag) {
                restoredIdx = static_cast<int>(i);
            }
        }
        cache = next;
        if (preserveSelection && !next.empty()) {
            if (restoredIdx >= 0) {
                lv.SelectedIndex(restoredIdx);
            } else {
                lv.SelectedIndex(prevSel >= 0 && static_cast<size_t>(prevSel) < next.size() ? prevSel : 0);
            }
        }
    };

    if (packedM2LiveList) {
        std::vector<std::pair<std::wstring, std::wstring>> nextLive;
        nextLive.reserve(files.Size());
        for (uint32_t i = 0; i < files.Size(); ++i) {
            auto f = files.GetObjectAt(i);
            auto path = std::wstring(f.GetNamedString(L"path"));
            auto packId = std::wstring(f.GetNamedString(L"pack_id"));
            auto shortPack = packId.size() > 12 ? packId.substr(0, 12) : packId;
            auto comp = std::wstring(f.GetNamedString(L"compression"));
            bool enc = f.GetNamedBoolean(L"encrypted");
            uint64_t bytes = static_cast<uint64_t>(f.GetNamedNumber(L"bytes"));
            uint64_t rev = static_cast<uint64_t>(f.GetNamedNumber(L"logical_revision", 1));
            uint64_t pgen = static_cast<uint64_t>(f.GetNamedNumber(L"pack_manifest_generation", 1));
            std::wstring label = path + L"  ·  " + std::to_wstring(bytes) + L" B  ·  Rev " + std::to_wstring(rev) +
                                 L"  ·  Pack " + shortPack + L"… (MGen " + std::to_wstring(pgen) + L", " + comp +
                                 (enc ? L"+enc)" : L"+plain)");
            nextLive.emplace_back(std::move(label), std::move(path));
        }
        syncListIfChanged(packedM2LiveList, packedM2LiveCache, nextLive, true);
    }

    if (packedM2SingletonList) {
        std::vector<std::pair<std::wstring, std::wstring>> nextSingletons;
        nextSingletons.reserve(singletons.Size());
        for (uint32_t i = 0; i < singletons.Size(); ++i) {
            auto s = singletons.GetObjectAt(i);
            auto path = std::wstring(s.GetNamedString(L"path"));
            uint64_t bytes = static_cast<uint64_t>(s.GetNamedNumber(L"bytes"));
            auto comp = std::wstring(s.GetNamedString(L"compression"));
            bool enc = s.GetNamedBoolean(L"encrypted");
            std::wstring label = path + L"  ·  " + std::to_wstring(bytes) + L" B (" + comp + (enc ? L"+enc" : L"+plain") +
                                 packed_m2_tr(L") — Waiting for >=2 same-directory records (0 stage files, no Raw fallback)",
                                              L") — 等待同目录凑满 >=2 文件组包（零 Stage 文件，绝不回退 Raw）");
            nextSingletons.emplace_back(std::move(label), std::move(path));
        }
        syncListIfChanged(packedM2SingletonList, packedM2SingletonCache, nextSingletons, false);
    }

    if (packedM2IssueList) {
        std::vector<std::pair<std::wstring, std::wstring>> nextIssues;
        std::vector<std::wstring> nextKinds;
        nextIssues.reserve(issues.Size());
        nextKinds.reserve(issues.Size());
        for (uint32_t i = 0; i < issues.Size(); ++i) {
            auto iss = issues.GetObjectAt(i);
            auto kind = std::wstring(iss.GetNamedString(L"kind"));
            std::wstring label, tagTarget;
            if (kind == L"same_name_new_file_id_conflict") {
                auto p = std::wstring(iss.GetNamedString(L"path"));
                auto expId = std::wstring(iss.GetNamedString(L"expected_physical_id"));
                auto obsId = std::wstring(iss.GetNamedString(L"observed_physical_id"));
                tagTarget = p;
                label = packed_m2_tr(L"[CONFLICT HOLD · Same-Name New FileID] ", L"[同名新物理文件冲突 HOLD] ") + p +
                        L" (expected FileID " + expId + L" vs new FileID " + obsId +
                        packed_m2_tr(L" — overwrite refused, prior Pack preserved)", L" — 已拒绝自动覆盖，旧 Pack 完整保留)");
            } else if (kind == L"missing_source_delete_hold") {
                auto p = std::wstring(iss.GetNamedString(L"path"));
                auto pk = std::wstring(iss.GetNamedString(L"pack_id"));
                tagTarget = p;
                label = packed_m2_tr(L"[RECOVERABLE DELETE HOLD · Missing File] ", L"[未确认缺失可恢复 HOLD] ") + p +
                        L" (Pack " + (pk.size() > 12 ? pk.substr(0, 12) : pk) +
                        packed_m2_tr(L"… retained — recover to disk or confirm logical delete)", L"… 已保留 — 可一键恢复文件或确认为逻辑删除墓碑)");
            } else if (kind == L"cross_scope_move_pending") {
                auto oldP = std::wstring(iss.GetNamedString(L"old_path"));
                auto newP = std::wstring(iss.GetNamedString(L"new_path"));
                auto lid = std::wstring(iss.GetNamedString(L"logical_id"));
                tagTarget = lid;
                label = packed_m2_tr(L"[CROSS-DIRECTORY / RULE MOVE HOLD] ", L"[跨目录/跨规则移动待确认 HOLD] ") +
                        oldP + L" -> " + newP + L" (" + std::wstring(iss.GetNamedString(L"old_compression")) + L" -> " +
                        std::wstring(iss.GetNamedString(L"new_compression")) + L")";
            } else if (kind == L"renamed_with_modified_content_hold") {
                auto oldP = std::wstring(iss.GetNamedString(L"old_path"));
                auto newP = std::wstring(iss.GetNamedString(L"new_path"));
                tagTarget = std::wstring(iss.GetNamedString(L"logical_id"));
                label = packed_m2_tr(L"[RENAME + CONTENT EDIT HOLD] ", L"[重命名同时修改内容 HOLD] ") + oldP + L" -> " + newP;
            } else if (kind == L"replacement_waiting_sibling") {
                auto p = std::wstring(iss.GetNamedString(L"path"));
                tagTarget = p;
                label = packed_m2_tr(L"[MODIFIED WAITING SIBLING] ", L"[同 FileID 修改待同目录伙伴重打包] ") + p;
            } else {
                auto det = std::wstring(iss.GetNamedString(L"detail", L"retained_attempt"));
                tagTarget = L"head";
                kind = L"head";
                label = packed_m2_tr(L"[RETAINED COMMIT ATTEMPT HOLD] ", L"[保留提交尝试 HOLD] ") + det;
            }
            nextIssues.emplace_back(std::move(label), std::move(tagTarget));
            nextKinds.push_back(std::move(kind));
        }
        packedM2IssueKinds = std::move(nextKinds);
        syncListIfChanged(packedM2IssueList, packedM2IssueCache, nextIssues, true);
    }

    if (packedM2TombstoneList) {
        std::vector<std::pair<std::wstring, std::wstring>> nextTombs;
        nextTombs.reserve(tombs.Size());
        for (uint32_t i = 0; i < tombs.Size(); ++i) {
            auto t = tombs.GetObjectAt(i);
            auto path = std::wstring(t.GetNamedString(L"last_live_path"));
            auto lid = std::wstring(t.GetNamedString(L"logical_id"));
            auto pk = std::wstring(t.GetNamedString(L"pack_id"));
            uint64_t dgen = static_cast<uint64_t>(t.GetNamedNumber(L"deleted_generation", 0));
            uint64_t bytes = static_cast<uint64_t>(t.GetNamedNumber(L"bytes", 0));
            auto reason = std::wstring(t.GetNamedString(L"reason", L"logical_delete"));
            std::wstring label = path + L"  ·  " + std::to_wstring(bytes) + L" B  ·  Tombstone @ Gen " +
                                 std::to_wstring(dgen) + L" (" + reason + L", Historical Pack " +
                                 (pk.size() > 12 ? pk.substr(0, 12) : pk) + L"… preserved)";
            nextTombs.emplace_back(std::move(label), std::move(lid));
        }
        syncListIfChanged(packedM2TombstoneList, packedM2TombstoneCache, nextTombs, true);
    }

    packedM2ControlOnly=false;packedM2ActiveOwner=false;
    packed_m2_tray_update(trayState, phaseLabel);
    packed_m2_update_button_states();
}

winrt::fire_and_forget packed_m2_refresh_status(bool quietTimer = false) {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (quitting || !packedM2Record || packedM2RefreshBusy || (quietTimer && packedM2Busy)) {
        co_return;
    }
    packedM2RefreshBusy = true;
    auto rec = *packedM2Record;
    if (!quietTimer) {
        packed_m2_set_status(packed_m2_tr(L"Reading authenticated Marker2 control & catalog status…", L"正在读取已认证 Marker2 控制边界与 Catalog 状态…"));
    }
    PackedM2ExecOutput res;
    bool authed = false;
    co_await winrt::resume_background();
    authed = packed_m2_with_authenticated_master(rec, [&](std::wstring_view master) {
        res = packed_m2_invoke_cli(
            rec,
            rec.submode == L"desktop" ? L"desktop-status" : L"ordinary-status",
            master,
            false,
            60000);
        return res.ok;
    });
    co_await ui;
    packedM2RefreshBusy = false;
    if (quitting) co_return;
    const auto receipt=packed_m2_receipt(res.rawJson);
    if ((authed&&res.ok) || (rec.submode==L"desktop"&&receipt.valid&&receipt.active&&receipt.held)) {
        try {
            packed_m2_apply_status_json(res.rawJson);
            if (!quietTimer) {
                packed_m2_set_status(packedM2ControlOnly?packed_m2_tr(
                    L"Control response only; catalog not observed.",L"仅控制回执；未核验 Catalog。"):
                    packed_m2_tr(L"Authenticated Marker2 status refreshed.", L"已刷新受保护认证的 Marker2 实时状态。"));
            }
        } catch (...) {
            packedM2ControlOnly=true;packedM2CurrentPhase = L"unavailable";
            if (packedM2PhaseText) {
                packedM2PhaseText.Text(hstring(packed_m2_tr(
                    L"UNAVAILABLE · Status payload could not be parsed",
                    L"状态不可用 · 状态回执解析失败")));
            }
            packed_m2_tray_update(state_error, packed_m2_tr(L"Status parse failed", L"状态解析失败"));
            packed_m2_update_button_states();
            if (!quietTimer) {
                packed_m2_set_status(packed_m2_tr(L"Status payload parse failed.", L"状态回执解析失败。"));
            }
        }
    } else {
        if(rec.submode==L"desktop"){
            packedM2ControlOnly=true;
            if(packedM2GenText)packedM2GenText.Text(hstring(packed_m2_tr(
                L"Catalog not observed; previous entries are stale",L"本次未核验 Catalog；旧条目保留但已过期")));
        }
        if (rec.submode==L"desktop" || !quietTimer || packedM2CurrentPhase == L"unavailable") {
            packedM2ControlOnly=true;packedM2CurrentPhase = L"unavailable";
            if (packedM2PhaseText) {
                packedM2PhaseText.Text(hstring(packed_m2_tr(
                    L"UNAVAILABLE · Authentication or status check failed",
                    L"状态不可用 · 认证或状态查询失败")));
            }
            packed_m2_tray_update(state_error, packed_m2_tr(L"Status unavailable", L"状态不可用"));
            packed_m2_update_button_states();
        }
        if (!quietTimer) {
            packed_m2_set_status(packed_m2_tr(L"Could not authenticate Marker2 status: ", L"无法认证读取 Marker2 状态：") + res.diag);
        }
    }
}

winrt::fire_and_forget packed_m2_trigger_control(std::wstring action) {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (packedM2Busy || !packedM2Record || (packedM2Record->submode==L"desktop"&&
        (packedM2CurrentPhase==L"unavailable"||(action==L"enable"&&packedM2ActiveOwner)))) co_return;
    auto rec = *packedM2Record;
    packed_m2_set_busy(true);
    packed_m2_set_status(packed_m2_tr(L"Submitting sealed control action: ", L"正在向独立控制边界写入认证指令：") + action + L"…");

    PackedM2ExecOutput ctrlOut, statusOut;
    bool ok = false;
    co_await winrt::resume_background();
    ok = packed_m2_with_authenticated_master(rec, [&](std::wstring_view master) {
        if (rec.submode != L"desktop") {
            ctrlOut = packed_m2_invoke_cli(rec, L"ordinary-control --action " + action + L" --execute", master);
            if (!ctrlOut.ok) return false;
            statusOut = packed_m2_invoke_cli(rec, L"ordinary-status", master);
            return statusOut.ok;
        }
        if(action!=L"enable"&&action!=L"resume"&&action!=L"wake"&&action!=L"pause"&&action!=L"stop")return false;
        ctrlOut=packed_m2_invoke_cli(rec,L"desktop-control --action "+action+L" --execute",master);
        const auto receipt=packed_m2_receipt(ctrlOut.rawJson);
        statusOut=ctrlOut;
        if(!ctrlOut.ok||!receipt.valid||!receipt.applied||receipt.operation!=action)return false;
        // A live owner already dispatched the request, including its exact
        // ledger stamp. No implicit retry, daemon spawn or run-once.
        if(receipt.active)return true;
        // Explicit idle Enable is the one authorized daemon-start operation;
        // a status-only response or a resume/wake cannot launch a second owner.
        if(action==L"enable"&&receipt.daemonKnown&&!receipt.daemon){
            auto started=packed_m2_invoke_cli(rec,L"desktop-daemon --interval-ms "+
                std::to_wstring(rec.intervalMs)+L" --execute",master,true);
            if(!started.ok)return false;
        }
        // Subsequent observation is read-only. It never replaces the
        // mutation receipt with an assumed transition based on substring.
        auto current=packed_m2_invoke_cli(rec,L"desktop-status",master);
        if(packed_m2_receipt(current.rawJson).valid)statusOut=std::move(current);
        return true;
    });
    co_await ui;
    packed_m2_set_busy(false);
    if(rec.submode==L"desktop"){
        const auto receipt=packed_m2_receipt(ctrlOut.rawJson);
        const auto current=packed_m2_receipt(statusOut.rawJson);
        if(current.valid){try{packed_m2_apply_status_json(statusOut.rawJson);}catch(...){}}
        else{packedM2ControlOnly=true;packedM2CurrentPhase=L"unavailable";packed_m2_update_button_states();}
        packed_m2_set_status(ok&&receipt.valid&&receipt.applied&&receipt.operation==action?
            packed_m2_tr(L"Authenticated control action applied; phase shown separately: ",L"已认证控制指令生效；实际阶段单独显示：")+action:
            packed_m2_tr(L"Control held or unconfirmed; inspect current status, do not replay: ",L"控制挂起或未确认；请检查当前状态，不要重发：")+action);
    } else if (ok && statusOut.ok) {
        try { packed_m2_apply_status_json(statusOut.rawJson); } catch (...) {}
        packed_m2_set_status(packed_m2_tr(L"Marker2 batch control response received: ", L"已收到 Marker2 批次控制回执：") + action);
    } else {
        packed_m2_set_status(packed_m2_tr(L"Control action rejected or unconfirmed: ", L"控制指令被拒绝或未确认：") +
                             (!ctrlOut.diag.empty() ? ctrlOut.diag : statusOut.diag));
    }
}

winrt::fire_and_forget packed_m2_trigger_resolve(std::wstring resolveAction, bool fromTombstoneList = false) {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (packedM2Busy || !packedM2Record || packedM2ControlOnly || packedM2Record->submode != L"desktop") co_return;
    std::wstring target = L"head";
    if (resolveAction != L"reconcile-committed-head") {
        auto list = fromTombstoneList ? packedM2TombstoneList : packedM2IssueList;
        if (!list || list.SelectedIndex() < 0) co_return;
        auto item = list.SelectedItem().try_as<ListViewItem>();
        if (!item || !item.Tag()) co_return;
        target = std::wstring(unbox_value<hstring>(item.Tag()));
    }
    auto rec = *packedM2Record;
    packed_m2_set_busy(true);
    packed_m2_set_status(packed_m2_tr(L"Executing authenticated recovery / conflict action: ", L"正在执行认证冲突/恢复动作：") + resolveAction + L" (" + target + L")…");

    PackedM2ExecOutput out;
    bool ok = false;
    co_await winrt::resume_background();
    ok = packed_m2_with_authenticated_master(rec, [&](std::wstring_view master) {
        out = packed_m2_invoke_cli(
            rec,
            L"desktop-resolve --action " + resolveAction + L" --target " + quote(target) + L" --execute",
            master);
        return out.ok;
    });
    co_await ui;
    packed_m2_set_busy(false);
    if (ok && out.ok) {
        try { packed_m2_apply_status_json(out.rawJson); } catch (...) {}
        packed_m2_set_status(packed_m2_tr(L"Completed recovery action: ", L"已完成冲突/恢复处理：") + resolveAction + L" -> " + target);
    } else {
        packed_m2_set_status(packed_m2_tr(L"Recovery action refused (state preserved): ", L"恢复/确认动作未满足前置条件（原状态与旧 Pack 已安全保留）：") + out.diag);
    }
}

winrt::fire_and_forget packed_m2_trigger_cold_read() {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (packedM2Busy || !packedM2Record || packedM2ControlOnly || !packedM2LiveList || packedM2LiveList.SelectedIndex() < 0) co_return;
    auto item = packedM2LiveList.SelectedItem().try_as<ListViewItem>();
    if (!item || !item.Tag()) co_return;
    std::wstring relPath = std::wstring(unbox_value<hstring>(item.Tag()));
    auto rec = *packedM2Record;
    packed_m2_set_busy(true);
    packed_m2_set_status(packed_m2_tr(L"Running independent cold readback (BLAKE3) from Data Pack…", L"正在从 Data Pack 执行独立冷读与校验 (BLAKE3)…"));

    PackedM2ExecOutput out;
    bool ok = false;
    co_await winrt::resume_background();
    auto verifyParent = packed_m2_state_parent() / L"cold-verify";
    std::error_code ec;
    auto outFile = verifyParent / (L"verify-" + storage_id() + L".bin");
    ok = packed_m2_with_authenticated_master(rec, [&](std::wstring_view master) {
        out = packed_m2_invoke_cli(
            rec,
            L"desktop-read --path " + quote(relPath) + L" --output " + quote(outFile.wstring()) + L" --execute",
            master);
        return out.ok;
    });
    fs::remove(outFile, ec);
    co_await ui;
    packed_m2_set_busy(false);
    if (ok && out.ok) {
        try {
            auto j = Windows::Data::Json::JsonObject::Parse(to_hstring(out.rawJson));
            auto b3 = std::wstring(j.GetNamedString(L"blake3"));
            auto pk = std::wstring(j.GetNamedString(L"pack_id"));
            uint64_t bytes = static_cast<uint64_t>(j.GetNamedNumber(L"bytes"));
            packed_m2_set_status(
                packed_m2_tr(L"Cold-Read Verified: ", L"独立冷读校验通过：") + relPath +
                L" (" + std::to_wstring(bytes) + L" B, Pack " + (pk.size() > 12 ? pk.substr(0, 12) : pk) +
                L"…) | BLAKE3=" + b3);
        } catch (...) {
            packed_m2_set_status(packed_m2_tr(L"Cold-read succeeded.", L"独立冷读校验成功。"));
        }
    } else {
        packed_m2_set_status(packed_m2_tr(L"Cold-read verification failed: ", L"独立冷读校验失败：") + out.diag);
    }
}

void packed_m2_browse_folder(TextBox const& target, bool createChildSuffix) {
    auto dialog = create_instance<IFileOpenDialog>(CLSID_FileOpenDialog);
    DWORD options{};
    check_hresult(dialog->GetOptions(&options));
    check_hresult(dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_PATHMUSTEXIST));
    auto hr = dialog->Show(hwnd(settings));
    if (hr == HRESULT_FROM_WIN32(ERROR_CANCELLED)) return;
    check_hresult(hr);
    com_ptr<IShellItem> item;
    check_hresult(dialog->GetResult(item.put()));
    PWSTR name = nullptr;
    check_hresult(item->GetDisplayName(SIGDN_FILESYSPATH, &name));
    fs::path p(name);
    CoTaskMemFree(name);
    if (createChildSuffix) p /= L"CloudSync-packrepo-" + profileId;
    target.Text(hstring(p.wstring()));
}

winrt::fire_and_forget packed_m2_submit_setup() {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (packedM2Busy || profile_exists(profileId) || !managed_master_cache::valid_profile(profileId)) co_return;

    bool enrollExisting = packedM2ModeCombo && packedM2ModeCombo.SelectedIndex() == 1;
    fs::path wsPath = packedM2WorkspaceBox ? fs::path(std::wstring(packedM2WorkspaceBox.Text())) : fs::path{};
    fs::path repoPath = packedM2RepoBox ? fs::path(std::wstring(packedM2RepoBox.Text())) : fs::path{};
    fs::path existingState = packedM2ExistingStateBox ? fs::path(std::wstring(packedM2ExistingStateBox.Text())) : fs::path{};
    int targetIdx = packedM2TargetCombo ? packedM2TargetCombo.SelectedIndex() : 1;
    std::wstring targetFlag = (targetIdx == 0) ? L"8-mib" : (targetIdx == 2) ? L"32-mib" : L"16-mib";
    uint64_t targetBytes = (targetIdx == 0) ? (8ull * 1024 * 1024) : (targetIdx == 2) ? (32ull * 1024 * 1024) : (16ull * 1024 * 1024);
    int compIdx = packedM2CompCombo ? packedM2CompCombo.SelectedIndex() : 0;
    std::wstring compFlag = (compIdx == 1) ? L"gzip" : (compIdx == 2) ? L"raw" : L"zstd";
    bool encryptOn = packedM2CryptCheck ? toggle_checked(packedM2CryptCheck) : false;
    std::wstring rulesSpec = packedM2RulesBox ? std::wstring(packedM2RulesBox.Text()) : L"";
    uint64_t intervalSec = 5;
    if (!enrollExisting) {
        try {
            if (packedM2IntervalBox) {
                intervalSec = parse_interval(std::wstring(packedM2IntervalBox.Text()), 1, 3600, L"Invalid interval");
            }
        } catch (...) {
            packed_m2_set_status(packed_m2_tr(L"Schedule interval must be 1–3600 seconds.", L"持续调度周期须为 1–3600 秒。"));
            co_return;
        }
        if (!managed_local_manual::valid_path_text(wsPath) || !managed_local_manual::valid_path_text(repoPath)) {
            packed_m2_set_status(packed_m2_tr(L"Enter distinct absolute local workspace and repository paths.", L"请填写彼此独立的本地工作区绝对路径与 Data Pack 仓库绝对路径。"));
            co_return;
        }
    } else {
        packed_m2_set_status(packed_m2_tr(L"Existing enrollment needs explicit storage configuration, workspace and authenticated registered profile. The older state-only setup is not admitted.", L"连接已有仓库必须明确选择存储配置、工作目录和已认证的注册工作区。旧版仅状态目录的入口已停用，不会猜测。"));
        co_return;
    }

    std::wstring master = packedM2MasterBox ? std::wstring(packedM2MasterBox.Password()) : L"";
    std::wstring confirm = packedM2ConfirmBox ? std::wstring(packedM2ConfirmBox.Password()) : L"";
    managed_master_cache::Wipe mWipe{master}, cWipe{confirm};

    if (master.empty() || (!enrollExisting && master != confirm)) {
        packed_m2_set_status(packed_m2_tr(L"Enter matching non-empty shared master keys.", L"请输入非空且两次一致的共享主密钥。"));
        co_return;
    }
    if (packedM2MasterBox) packedM2MasterBox.Password(L"");
    if (packedM2ConfirmBox) packedM2ConfirmBox.Password(L"");

    packed_m2_set_busy(true);
    packed_m2_set_status(packed_m2_tr(L"Initializing & authenticating Marker2 Data Pack owner + scoped DPAPI grant…", L"正在初始化并认证 Marker2 Data Pack 持久控制边界与本机专属 DPAPI 凭据…"));

    PackedM2SavedRecord savedRec;
    PackedM2ExecOutput initOut, enableOut, statusOut;
    bool enrolledOk = false;
    std::wstring errDetail;

    co_await winrt::resume_background();
    try {
        if (!enrollExisting) {
            std::error_code ec;
            if (!wsPath.parent_path().empty() && !fs::exists(wsPath.parent_path(), ec)) {
                fs::create_directories(wsPath.parent_path(), ec);
            }
            if (!repoPath.parent_path().empty() && !fs::exists(repoPath.parent_path(), ec)) {
                fs::create_directories(repoPath.parent_path(), ec);
            }
            auto stateDir = packed_m2_allocate_new_state();
            std::wstring cmd = L"desktop-init --workspace " + quote(wsPath.wstring()) +
                               L" --repository " + quote(repoPath.wstring()) +
                               L" --target " + targetFlag +
                               L" --compression " + compFlag +
                               (encryptOn ? L" --content-crypt" : L"") +
                               L" --interval-ms " + std::to_wstring(intervalSec * 1000ull);
            if (!rulesSpec.empty()) {
                cmd += L" --folder-rules " + quote(rulesSpec);
            }
            cmd += L" --execute";
            savedRec.grant.profile=profileId;savedRec.workspace=wsPath;savedRec.repository=repoPath;savedRec.state=stateDir;savedRec.storage=managed_local_manual::fresh_owner_config(profileId,repoPath);
            initOut = packed_m2_invoke_cli(savedRec, cmd, master,false,120000,true);
            if (!initOut.ok) {
                errDetail = initOut.diag;
            } else {
                auto j = Windows::Data::Json::JsonObject::Parse(to_hstring(initOut.rawJson));
                savedRec.submode = L"desktop";
                savedRec.grant.profile = profileId;
                savedRec.grant.repository = std::wstring(j.GetNamedString(L"repository_id"));
                savedRec.grant.binding = std::wstring(j.GetNamedString(L"binding_id"));
                savedRec.workspace = std::wstring(j.GetNamedString(L"workspace"));
                savedRec.state = std::wstring(j.GetNamedString(L"state"));
                savedRec.repository = std::wstring(j.GetNamedString(L"repository"));
                savedRec.controlRoot = std::wstring(j.GetNamedString(L"control_root"));
                savedRec.grant.workspace_id = std::wstring(j.GetNamedString(L"workspace_file_id"));
                savedRec.grant.state_id = std::wstring(j.GetNamedString(L"state_file_id"));
                savedRec.grant.repository_id = std::wstring(j.GetNamedString(L"repository_file_id"));
                savedRec.grant.state_lock_id = std::wstring(j.GetNamedString(L"state_lock_file_id"));
                savedRec.grant.public_id = std::wstring(j.GetNamedString(L"public_file_id"));
                savedRec.grant.public_digest = std::wstring(j.GetNamedString(L"public_digest"));
                savedRec.grant.profile_id = std::wstring(j.GetNamedString(L"profile_file_id"));
                savedRec.grant.profile_digest = std::wstring(j.GetNamedString(L"profile_digest"));
                savedRec.grant.selection_digest = std::wstring(j.GetNamedString(L"selection_digest"));
                savedRec.grant.revision = static_cast<unsigned>(j.GetNamedNumber(L"selected_revision"));
                savedRec.targetBytes = targetBytes;
                savedRec.compression = compFlag;
                savedRec.contentCrypt = encryptOn;
                savedRec.intervalMs = intervalSec * 1000ull;
                savedRec.folderRules = rulesSpec;

                managed_packed_master_grant::ReviewFacts facts{
                    true,
                    fs::is_regular_file(executable_dir() / L"cloudsync.exe"),
                    j.GetNamedString(L"mode") == L"marker2_enrollment_review",
                    packed_m2_dirs_intact(savedRec),
                    !j.GetNamedBoolean(L"credential_returned", true),
                    !j.GetNamedBoolean(L"enrollment_written", true),
                    !j.GetNamedBoolean(L"ordinary_v1_activated", true) && !profile_is_managed_manual(profileId)
                };
                packed_m2_store_new_profile(savedRec, master, facts);

                // Enable task and spawn persistent single-owner background daemon!
                enableOut = packed_m2_invoke_cli(savedRec, L"desktop-control --action enable --execute", master);
                const auto enableReceipt=packed_m2_receipt(enableOut.rawJson);
                if(enableOut.ok&&enableReceipt.valid&&enableReceipt.applied&&!enableReceipt.active&&
                   enableReceipt.operation==L"enable"&&enableReceipt.daemonKnown&&!enableReceipt.daemon)
                    (void)packed_m2_invoke_cli(savedRec,L"desktop-daemon --interval-ms "+
                        std::to_wstring(savedRec.intervalMs)+L" --execute",master,true);
                for (int i = 0; i < 15; ++i) {
                    Sleep(140);
                    statusOut = packed_m2_invoke_cli(savedRec, L"desktop-status", master);
                    if (statusOut.ok && statusOut.rawJson.find("\"daemon_alive\":true") != std::string::npos) {
                        break;
                    }
                }
                enrolledOk = true;
            }
        } else {
            // Explicit owner inputs are mandatory. The old state-only path is
            // intentionally unreachable until a new attach flow supplies them.
            errDetail=L"managed-owner-binding-required";
        }
    } catch (...) {
        errDetail = packed_m2_tr(
            L"Could not complete Marker2 setup. Check your paths, permissions and shared key, then try again.",
            L"无法完成 Marker2 设置，请检查路径、权限和共享密钥后重试。");
    }

    co_await ui;
    packed_m2_set_busy(false);
    if (enrolledOk) {
        packedM2Record = savedRec;
        packed_m2_render_dashboard();
        if (statusOut.ok) {
            try { packed_m2_apply_status_json(statusOut.rawJson); } catch (...) {}
        }
        const auto observed=packed_m2_receipt(statusOut.rawJson);
        const bool live=statusOut.ok&&observed.valid&&observed.daemonKnown&&observed.daemon;
        packed_m2_set_status(live?packed_m2_tr(
            L"Marker2 profile enrolled; owner observed online.",L"Marker2 工作区已完成认证登记，并已核验 Owner 在线。"):
            packed_m2_tr(L"Marker2 profile enrolled; owner start not confirmed. Inspect status before enabling.",
                L"Marker2 工作区已完成认证登记；Owner 启动尚未确认，请检查状态后再启用。"));
    } else {
        packed_m2_set_status(packed_m2_tr(L"Marker2 setup did not complete: ", L"Marker2 工作区登记未完成：") + errDetail);
    }
}

void packed_m2_bind_window_chrome(FrameworkElement const& content) {
    if (!settings || !content) return;
    apply_taskbar_state_icon(packedM2TrayIconState < 0 ? state_offline : packedM2TrayIconState);
    apply_title_theme(settings, content.ActualTheme());
    auto weak = get_weak();
    content.ActualThemeChanged([weak](FrameworkElement const& el, auto&&) {
        if (auto self = weak.get(); self && !self->quitting && self->settings) {
            apply_title_theme(self->settings, el.ActualTheme());
        }
    });
}

void packed_m2_render_setup() {
    auto weak = get_weak();
    StackPanel root;
    root.Spacing(12);
    root.Padding({24, 20, 24, 24});
    Automation::AutomationProperties::SetAutomationId(root, L"Marker2SetupRoot");

    root.Children().Append(raw_text(hstring(packed_m2_tr(
        L"Set up Data Pack (marker2) Small-File Workspace (Experimental)",
        L"启用 Data Pack (marker2) 小文件持续聚合工作区（实验性特性）")), 21, true));
    root.Children().Append(raw_subdued(hstring(packed_m2_tr(
        L"Explicitly adopts marker2 directory Data Packs (Compress -> Encrypt -> Pack, 8/16/32 MiB targets, >=2 records per pack). Singletons wait safely with 0 stage writes and never fall back to Raw. Strictly isolated from legacy V1 ManagedLocal.",
        L"显式采用 marker2 同目录小文件 Data Pack（逐文件压缩 -> 加密 -> 聚合成 8/16/32 MiB 大包，每包 >=2 条记录）。不足 2 条的单文件显式待凑对（零 Stage 写入、绝不回退 Raw），与旧版 V1 完全隔离，使用独立持久控制边界与专属 DPAPI 凭据。")), 13));
    auto experimentalNote=raw_text(hstring(packed_m2_tr(
        L"Experimental packing: with provider-native recycle, packed items do not have history or recycle; only member references are unlisted and garbage collected. With qualified CloudSync-owned recycle, archived/trash members use logical references and physical reclamation waits for garbage collection.",
        L"实验性打包：选择供应商原生回收路径时，已打包文件不支持历史或回收，仅移除成员引用并垃圾回收；选择已核验的 CloudSync 自有回收路径时，历史与回收按逻辑引用管理，物理空间等待垃圾回收。")),13);
    experimentalNote.TextWrapping(TextWrapping::Wrap);root.Children().Append(experimentalNote);

    packedM2ModeCombo = ComboBox();
    packedM2ModeCombo.Header(box_value(hstring(packed_m2_tr(L"Enrollment Mode", L"登记模式"))));
    packedM2ModeCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
    packedM2ModeCombo.Items().Append(box_value(hstring(packed_m2_tr(L"Create & enable new Marker2 Data Pack workspace (Experimental)", L"新建并启用全新 Marker2 Data Pack 持续聚合工作区（实验性特性）"))));
    packedM2ModeCombo.Items().Append(box_value(hstring(packed_m2_tr(L"Review & enroll existing Marker2 batch state", L"审查并接入已有 Marker2 批次状态目录"))));
    packedM2ModeCombo.SelectedIndex(0);
    Automation::AutomationProperties::SetAutomationId(packedM2ModeCombo, L"Marker2SetupMode");
    root.Children().Append(packedM2ModeCombo);

    packedM2NewPanel = StackPanel();
    packedM2NewPanel.Spacing(10);

    auto wsGrid = Grid();
    col_def(wsGrid, GridUnitType::Star);
    col_def(wsGrid, GridUnitType::Auto);
    wsGrid.ColumnSpacing(8);
    packedM2WorkspaceBox = TextBox();
    packedM2WorkspaceBox.Header(box_value(hstring(packed_m2_tr(L"Local Workspace Folder (fresh, no .cloudsync V1 marker)", L"本地工作目录（全新目录，不含旧 .cloudsync 标记）"))));
    Automation::AutomationProperties::SetAutomationId(packedM2WorkspaceBox, L"Marker2WorkspaceBox");
    wsGrid.Children().Append(packedM2WorkspaceBox);
    auto wsBrowse = button(hstring(packed_m2_tr(L"Browse…", L"浏览…")));
    wsBrowse.VerticalAlignment(VerticalAlignment::Bottom);
    wsBrowse.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) try { self->packed_m2_browse_folder(self->packedM2WorkspaceBox, false); } catch (...) {} });
    Grid::SetColumn(wsBrowse, 1);
    wsGrid.Children().Append(wsBrowse);
    packedM2NewPanel.Children().Append(wsGrid);

    auto repoGrid = Grid();
    col_def(repoGrid, GridUnitType::Star);
    col_def(repoGrid, GridUnitType::Auto);
    repoGrid.ColumnSpacing(8);
    packedM2RepoBox = TextBox();
    packedM2RepoBox.Header(box_value(hstring(packed_m2_tr(L"New Marker2 Data Pack Repository Path (uncreated target dir)", L"新建 Marker2 Data Pack 仓库路径（尚未创建的目标目录）"))));
    Automation::AutomationProperties::SetAutomationId(packedM2RepoBox, L"Marker2RepositoryBox");
    repoGrid.Children().Append(packedM2RepoBox);
    auto repoBrowse = button(hstring(packed_m2_tr(L"Browse…", L"浏览…")));
    repoBrowse.VerticalAlignment(VerticalAlignment::Bottom);
    repoBrowse.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) try { self->packed_m2_browse_folder(self->packedM2RepoBox, true); } catch (...) {} });
    Grid::SetColumn(repoBrowse, 1);
    repoGrid.Children().Append(repoBrowse);
    packedM2NewPanel.Children().Append(repoGrid);

    auto optsGrid = Grid();
    col_def(optsGrid, GridUnitType::Star);
    col_def(optsGrid, GridUnitType::Star);
    col_def(optsGrid, GridUnitType::Star);
    optsGrid.ColumnSpacing(10);

    packedM2TargetCombo = ComboBox();
    packedM2TargetCombo.Header(box_value(hstring(packed_m2_tr(L"Target Pack Size", L"目标 Pack 大小"))));
    packedM2TargetCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
    packedM2TargetCombo.Items().Append(box_value(hstring(L"8 MiB")));
    packedM2TargetCombo.Items().Append(box_value(hstring(L"16 MiB")));
    packedM2TargetCombo.Items().Append(box_value(hstring(L"32 MiB")));
    packedM2TargetCombo.SelectedIndex(1);
    Automation::AutomationProperties::SetAutomationId(packedM2TargetCombo, L"Marker2TargetCombo");
    optsGrid.Children().Append(packedM2TargetCombo);

    packedM2CompCombo = ComboBox();
    packedM2CompCombo.Header(box_value(hstring(packed_m2_tr(L"Default Compression", L"默认逐文件压缩"))));
    packedM2CompCombo.HorizontalAlignment(HorizontalAlignment::Stretch);
    packedM2CompCombo.Items().Append(box_value(hstring(L"zstd")));
    packedM2CompCombo.Items().Append(box_value(hstring(L"gzip")));
    packedM2CompCombo.Items().Append(box_value(hstring(L"raw")));
    packedM2CompCombo.SelectedIndex(0);
    Automation::AutomationProperties::SetAutomationId(packedM2CompCombo, L"Marker2CompressionCombo");
    Grid::SetColumn(packedM2CompCombo, 1);
    optsGrid.Children().Append(packedM2CompCombo);

    packedM2IntervalBox = TextBox();
    packedM2IntervalBox.Header(box_value(hstring(packed_m2_tr(L"Schedule Interval (sec)", L"持续调度周期 (秒)"))));
    packedM2IntervalBox.Text(L"4");
    Automation::AutomationProperties::SetAutomationId(packedM2IntervalBox, L"Marker2IntervalBox");
    Grid::SetColumn(packedM2IntervalBox, 2);
    optsGrid.Children().Append(packedM2IntervalBox);
    packedM2NewPanel.Children().Append(optsGrid);

    packedM2CryptCheck = CheckBox();
    packedM2CryptCheck.Content(box_value(hstring(packed_m2_tr(L"Enable per-file AEAD content encryption before packing", L"启用逐文件 AEAD 内容加密后再聚合入包 (Compress -> Encrypt -> Pack)"))));
    packedM2CryptCheck.IsChecked(false);
    Automation::AutomationProperties::SetAutomationId(packedM2CryptCheck, L"Marker2EncryptToggle");
    packedM2NewPanel.Children().Append(packedM2CryptCheck);

    packedM2RulesBox = TextBox();
    packedM2RulesBox.Header(box_value(hstring(packed_m2_tr(L"Optional Per-Subfolder Rules (e.g. Docs=zstd:enc,RawNotes=raw:plain)", L"可选子目录独立压缩/加密规则（例如 Docs=zstd:enc,RawNotes=raw:plain）"))));
    packedM2RulesBox.PlaceholderText(L"Docs=zstd:enc,RawNotes=raw:plain");
    Automation::AutomationProperties::SetAutomationId(packedM2RulesBox, L"Marker2FolderRulesBox");
    packedM2NewPanel.Children().Append(packedM2RulesBox);

    root.Children().Append(packedM2NewPanel);

    packedM2EnrollPanel = StackPanel();
    packedM2EnrollPanel.Spacing(10);
    packedM2EnrollPanel.Visibility(Visibility::Collapsed);
    packedM2ExistingStateBox = TextBox();
    packedM2ExistingStateBox.Header(box_value(hstring(packed_m2_tr(L"Existing Marker2 State Folder", L"已有 Marker2 私有状态目录"))));
    Automation::AutomationProperties::SetAutomationId(packedM2ExistingStateBox, L"Marker2ExistingStateBox");
    packedM2ExistingStateBox.IsEnabled(false);packedM2EnrollPanel.Children().Append(packedM2ExistingStateBox);
    packedM2EnrollPanel.Children().Append(raw_text(hstring(packed_m2_tr(L"State-only enrollment is not permitted. Existing storage remains untouched.",L"不允许仅凭状态目录建立连接，原有存储保持不变。")),13));
    root.Children().Append(packedM2EnrollPanel);

    packedM2MasterBox = PasswordBox();
    packedM2MasterBox.Header(box_value(hstring(packed_m2_tr(L"Shared Master Key (protected via scoped Windows DPAPI)", L"共享主密钥（验证后使用专属作用域 Windows DPAPI 保护，不落盘明文）"))));
    Automation::AutomationProperties::SetAutomationId(packedM2MasterBox, L"Marker2MasterBox");
    root.Children().Append(packedM2MasterBox);

    packedM2ConfirmBox = PasswordBox();
    packedM2ConfirmBox.Header(box_value(hstring(packed_m2_tr(L"Confirm Shared Master Key", L"确认共享主密钥"))));
    Automation::AutomationProperties::SetAutomationId(packedM2ConfirmBox, L"Marker2ConfirmBox");
    root.Children().Append(packedM2ConfirmBox);

    packedM2ModeCombo.SelectionChanged([weak](auto&&, auto&&) {
        auto self = weak.get();
        if (!self || self->quitting || !self->packedM2ModeCombo) return;
        bool enroll = self->packedM2ModeCombo.SelectedIndex() == 1;
        if (self->packedM2NewPanel) self->packedM2NewPanel.Visibility(enroll ? Visibility::Collapsed : Visibility::Visible);
        if (self->packedM2EnrollPanel) self->packedM2EnrollPanel.Visibility(enroll ? Visibility::Visible : Visibility::Collapsed);
        if (self->packedM2ConfirmBox) self->packedM2ConfirmBox.Visibility(enroll ? Visibility::Collapsed : Visibility::Visible);
    });

    auto btnRow = Grid();
    col_def(btnRow, GridUnitType::Star);
    col_def(btnRow, GridUnitType::Auto);
    btnRow.ColumnSpacing(10);
    packedM2SubmitBtn = button(hstring(packed_m2_tr(L"Authenticate, Enroll & Start Continuous Owner", L"认证登记并启动 Marker2 持续聚合同步")));
    packedM2SubmitBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    apply_accent_button(packedM2SubmitBtn);
    Automation::AutomationProperties::SetAutomationId(packedM2SubmitBtn, L"Marker2SetupSubmit");
    packedM2SubmitBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_submit_setup(); });
    btnRow.Children().Append(packedM2SubmitBtn);

    auto cancelBtn = button(hstring(packed_m2_tr(L"Cancel", L"取消")));
    Automation::AutomationProperties::SetAutomationId(cancelBtn, L"Marker2SetupCancel");
    cancelBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->packedM2Busy && self->settings) self->settings.Close(); });
    Grid::SetColumn(cancelBtn, 1);
    btnRow.Children().Append(cancelBtn);
    root.Children().Append(btnRow);

    packedM2Progress = ProgressBar();
    packedM2Progress.IsIndeterminate(true);
    packedM2Progress.Visibility(Visibility::Collapsed);
    root.Children().Append(packedM2Progress);

    packedM2ActionStatus = raw_text(L"", 13);
    packedM2ActionStatus.TextWrapping(TextWrapping::Wrap);
    packedM2ActionStatus.IsTextSelectionEnabled(true);
    Automation::AutomationProperties::SetAutomationId(packedM2ActionStatus, L"Marker2ActionStatus");
    Automation::AutomationProperties::SetLiveSetting(packedM2ActionStatus, Automation::Peers::AutomationLiveSetting::Polite);
    root.Children().Append(packedM2ActionStatus);

    ScrollViewer sv;
    sv.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    sv.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    sv.Content(root);
    settings.Content(sv);
    packed_m2_bind_window_chrome(sv);
}

void packed_m2_render_dashboard() {
    if (!packedM2Record) return;
    auto weak = get_weak();
    auto const& rec = *packedM2Record;
    const bool isDesktop = rec.submode == L"desktop";
    packedM2LiveCache.clear();
    packedM2SingletonCache.clear();
    packedM2IssueCache.clear();
    packedM2IssueKinds.clear();
    packedM2TombstoneCache.clear();
    packed_m2_ensure_tray();

    StackPanel root;
    root.Spacing(12);
    root.Padding({22, 18, 22, 24});
    Automation::AutomationProperties::SetAutomationId(root, L"Marker2DashboardRoot");

    // 1. Header & Phase Card
    StackPanel statusInner;
    statusInner.Spacing(6);
    statusInner.Children().Append(raw_text(hstring(packed_m2_tr(
        L"Data Pack (marker2) Continuous Small-File Workspace",
        L"Data Pack (marker2) 同目录小文件持续聚合工作区") + L" [" + profileId + L"]"), 19, true));

    packedM2PhaseText = raw_text(hstring(packed_m2_tr(L"Checking authenticated control state…", L"正在核对独立控制边界状态…")), 15, true);
    Automation::AutomationProperties::SetAutomationId(packedM2PhaseText, L"Marker2PhaseText");
    statusInner.Children().Append(packedM2PhaseText);

    packedM2DaemonText = raw_text(L"", 13);
    Automation::AutomationProperties::SetAutomationId(packedM2DaemonText, L"Marker2DaemonText");
    statusInner.Children().Append(packedM2DaemonText);

    packedM2WakeText = raw_text(L"", 13);
    Automation::AutomationProperties::SetAutomationId(packedM2WakeText, L"Marker2WakeText");
    statusInner.Children().Append(packedM2WakeText);

    packedM2GenText = raw_text(L"", 13);
    Automation::AutomationProperties::SetAutomationId(packedM2GenText, L"Marker2GenText");
    statusInner.Children().Append(packedM2GenText);

    std::wstring pathsLine =
        packed_m2_tr(L"Workspace: ", L"工作目录：") + rec.workspace.wstring() +
        packed_m2_tr(L"  |  Repository: ", L"  |  Data Pack 仓库：") + rec.repository.wstring() +
        packed_m2_tr(L"  |  Target: ", L"  |  目标包：") + std::to_wstring(rec.targetBytes / (1024 * 1024)) + L" MiB (" +
        rec.compression + (rec.contentCrypt ? L"+enc)" : L"+plain)") +
        (rec.folderRules.empty() ? L"" : (L"  |  Rules: " + rec.folderRules));
    statusInner.Children().Append(raw_subdued(hstring(pathsLine), 12));

    packedM2BoundaryText = raw_subdued(hstring(
        packed_m2_tr(L"Dedicated Control Boundary (zero legacy V1 *.request files): ", L"独立持久控制边界（零旧版 V1 *.request 复用）：") +
        (rec.controlRoot.empty() ? rec.state.wstring() : rec.controlRoot.wstring())), 12);
    Automation::AutomationProperties::SetAutomationId(packedM2BoundaryText, L"Marker2BoundaryText");
    statusInner.Children().Append(packedM2BoundaryText);

    if (!isDesktop) {
        statusInner.Children().Append(raw_subdued(hstring(packed_m2_tr(
            L"Batch-enrolled mode: only Pause, Resume, Stop, and Refresh idle controls apply. Desktop daemon, live-pack browsing, and interactive conflict/tombstone tools are disabled.",
            L"已接入批次模式：仅支持暂停、恢复、停止与刷新状态控制；桌面守护进程、活跃包浏览与交互式冲突/墓碑工具不可用。")), 12));
    }

    packedM2PhaseBadge = card(statusInner);
    root.Children().Append(packedM2PhaseBadge);

    // Optional re-authentication key input (used if local DPAPI grant is unavailable)
    Expander reauthExpander;
    reauthExpander.Header(box_value(hstring(packed_m2_tr(
        L"Re-authenticate with shared master key (only if local DPAPI grant fails)",
        L"使用共享主密钥重新认证（仅在本机 DPAPI 凭据不可用时）"))));
    reauthExpander.HorizontalAlignment(HorizontalAlignment::Stretch);
    reauthExpander.HorizontalContentAlignment(HorizontalAlignment::Stretch);
    reauthExpander.IsExpanded(false);
    Automation::AutomationProperties::SetAutomationId(reauthExpander, L"Marker2ReauthExpander");
    StackPanel reauthBody;
    reauthBody.Spacing(6);
    packedM2ReauthBox = PasswordBox();
    packedM2ReauthBox.Header(box_value(hstring(packed_m2_tr(L"Shared Master Key", L"共享主密钥"))));
    packedM2ReauthBox.PlaceholderText(hstring(packed_m2_tr(
        L"Enter the original shared key, then click Refresh or an action",
        L"输入原共享主密钥后点击刷新状态或执行控制操作")));
    packedM2ReauthBox.PasswordRevealMode(PasswordRevealMode::Peek);
    Automation::AutomationProperties::SetAutomationId(packedM2ReauthBox, L"Marker2ReauthBox");
    reauthBody.Children().Append(packedM2ReauthBox);
    reauthBody.Children().Append(raw_subdued(hstring(packed_m2_tr(
        L"Used once for the next authenticated command and wiped from memory immediately afterward.",
        L"仅用于下一次认证命令，执行后立即从内存中擦除。")), 12));
    reauthExpander.Content(reauthBody);
    root.Children().Append(reauthExpander);

    // 2. Control Buttons Row
    auto ctrlGrid = Grid();
    ctrlGrid.ColumnSpacing(8);

    packedM2EnableBtn = button(hstring(packed_m2_tr(L"Enable / Start", L"启用守护")));
    packedM2EnableBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2EnableBtn, L"Marker2EnableBtn");
    packedM2EnableBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_control(L"enable"); });

    packedM2WakeBtn = button(hstring(packed_m2_tr(L"Wake / Sync Now", L"立即唤醒")));
    packedM2WakeBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    apply_accent_button(packedM2WakeBtn);
    Automation::AutomationProperties::SetAutomationId(packedM2WakeBtn, L"Marker2WakeBtn");
    packedM2WakeBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_control(L"wake"); });

    packedM2PauseBtn = button(hstring(packed_m2_tr(L"Pause", L"暂停")));
    packedM2PauseBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2PauseBtn, L"Marker2PauseBtn");
    packedM2PauseBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_control(L"pause"); });

    packedM2ResumeBtn = button(hstring(packed_m2_tr(L"Resume", L"恢复")));
    packedM2ResumeBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2ResumeBtn, L"Marker2ResumeBtn");
    packedM2ResumeBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_control(L"resume"); });

    packedM2StopBtn = button(hstring(packed_m2_tr(L"Stop (Sticky)", L"停止(粘滞)")));
    packedM2StopBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2StopBtn, L"Marker2StopBtn");
    packedM2StopBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_control(L"stop"); });

    packedM2RefreshBtn = button(hstring(packed_m2_tr(L"Refresh", L"刷新状态")));
    packedM2RefreshBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2RefreshBtn, L"Marker2RefreshBtn");
    packedM2RefreshBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_refresh_status(false); });

    int ctrlCol = 0;
    auto addCtrlBtn = [&](Button const& btn, bool visible) {
        btn.Visibility(visible ? Visibility::Visible : Visibility::Collapsed);
        if (!visible) return;
        col_def(ctrlGrid, GridUnitType::Star);
        Grid::SetColumn(btn, ctrlCol++);
        ctrlGrid.Children().Append(btn);
    };
    addCtrlBtn(packedM2EnableBtn, isDesktop);
    addCtrlBtn(packedM2WakeBtn, isDesktop);
    addCtrlBtn(packedM2PauseBtn, true);
    addCtrlBtn(packedM2ResumeBtn, true);
    addCtrlBtn(packedM2StopBtn, true);
    addCtrlBtn(packedM2RefreshBtn, true);
    root.Children().Append(ctrlGrid);

    packedM2Progress = ProgressBar();
    packedM2Progress.IsIndeterminate(true);
    packedM2Progress.Visibility(Visibility::Collapsed);
    root.Children().Append(packedM2Progress);

    packedM2ActionStatus = raw_text(L"", 13);
    packedM2ActionStatus.TextWrapping(TextWrapping::Wrap);
    packedM2ActionStatus.IsTextSelectionEnabled(true);
    Automation::AutomationProperties::SetAutomationId(packedM2ActionStatus, L"Marker2ActionStatus");
    Automation::AutomationProperties::SetLiveSetting(packedM2ActionStatus, Automation::Peers::AutomationLiveSetting::Polite);
    root.Children().Append(packedM2ActionStatus);

    // 3. Packed Live Files & Cold-Read Verification
    StackPanel liveSec;
    liveSec.Spacing(8);
    auto liveHeading = packed_m2_tr(
        L"Committed Data Pack Live Files (>=2 records per directory pack)",
        L"已入包活跃文件列表（同目录 >=2 条记录聚合 Data Pack）");
    liveSec.Children().Append(raw_text(hstring(liveHeading), 15, true));
    packedM2LiveList = packed_m2_make_list_view(155, L"Marker2LiveList", liveHeading);
    packedM2LiveList.SelectionChanged([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_update_button_states(); });
    liveSec.Children().Append(packedM2LiveList);

    auto liveBtnRow = Grid();
    col_def(liveBtnRow, GridUnitType::Star);
    col_def(liveBtnRow, GridUnitType::Auto);
    liveBtnRow.ColumnSpacing(8);
    packedM2ColdReadBtn = button(hstring(packed_m2_tr(
        L"Cold-Read & Verify Selected Record (BLAKE3)",
        L"独立冷读并校验选中文件 (BLAKE3)")));
    packedM2ColdReadBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2ColdReadBtn, L"Marker2ColdReadBtn");
    packedM2ColdReadBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_cold_read(); });
    liveBtnRow.Children().Append(packedM2ColdReadBtn);

    auto openWsBtn = button(hstring(packed_m2_tr(L"Open Workspace Folder", L"打开工作目录")));
    Automation::AutomationProperties::SetAutomationId(openWsBtn, L"Marker2OpenFolderBtn");
    openWsBtn.Click([weak](auto&&, auto&&) {
        if (auto self = weak.get(); self && self->packedM2Record) ShellExecuteW(nullptr, L"open", self->packedM2Record->workspace.c_str(), nullptr, nullptr, SW_SHOWNORMAL);
    });
    Grid::SetColumn(openWsBtn, 1);
    liveBtnRow.Children().Append(openWsBtn);
    liveSec.Children().Append(liveBtnRow);
    auto liveCard = card(liveSec);
    liveCard.Visibility(isDesktop ? Visibility::Visible : Visibility::Collapsed);
    root.Children().Append(liveCard);

    // 4. Waiting Singletons
    StackPanel singSec;
    singSec.Spacing(6);
    auto singHeading = packed_m2_tr(
        L"Pending Same-Directory Singletons (0 Stage Writes, Never Raw Fallback)",
        L"待凑对同目录单文件（等待同目录第 2 个文件组包 · 零 Stage 写入 · 不回退 Raw）");
    singSec.Children().Append(raw_text(hstring(singHeading), 15, true));
    packedM2SingletonList = packed_m2_make_list_view(110, L"Marker2SingletonList", singHeading);
    singSec.Children().Append(packedM2SingletonList);
    auto singCard = card(singSec);
    singCard.Visibility(isDesktop ? Visibility::Visible : Visibility::Collapsed);
    root.Children().Append(singCard);

    // 5. Conflicts, Missing-File Delete HOLDs & Cross-Scope Moves
    StackPanel issueSec;
    issueSec.Spacing(8);
    auto issueHeading = packed_m2_tr(
        L"Conflicts, Unconfirmed Delete HOLDs & Cross-Rule Moves",
        L"冲突拒绝、未确认缺失可恢复 HOLD 与跨目录/跨规则移动审批");
    issueSec.Children().Append(raw_text(hstring(issueHeading), 15, true));
    packedM2IssueList = packed_m2_make_list_view(145, L"Marker2IssueList", issueHeading);
    packedM2IssueList.SelectionChanged([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_update_button_states(); });
    issueSec.Children().Append(packedM2IssueList);

    auto issBtnGrid = Grid();
    for (int i = 0; i < 4; ++i) col_def(issBtnGrid, GridUnitType::Star);
    issBtnGrid.ColumnSpacing(8);

    packedM2RecoverMissingBtn = button(hstring(packed_m2_tr(L"Recover Missing File", L"从 Pack 恢复缺失文件")));
    packedM2RecoverMissingBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2RecoverMissingBtn, L"Marker2RecoverMissingBtn");
    packedM2RecoverMissingBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_resolve(L"recover-missing", false); });
    issBtnGrid.Children().Append(packedM2RecoverMissingBtn);

    packedM2ConfirmDeleteBtn = button(hstring(packed_m2_tr(L"Confirm Logical Delete", L"确认为逻辑删除墓碑")));
    packedM2ConfirmDeleteBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2ConfirmDeleteBtn, L"Marker2ConfirmDeleteBtn");
    packedM2ConfirmDeleteBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_resolve(L"confirm-delete", false); });
    Grid::SetColumn(packedM2ConfirmDeleteBtn, 1);
    issBtnGrid.Children().Append(packedM2ConfirmDeleteBtn);

    packedM2ApproveMoveBtn = button(hstring(packed_m2_tr(L"Approve Cross-Move", L"批准跨目录/跨规则移动")));
    packedM2ApproveMoveBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2ApproveMoveBtn, L"Marker2ApproveMoveBtn");
    packedM2ApproveMoveBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_resolve(L"approve-cross-move", false); });
    Grid::SetColumn(packedM2ApproveMoveBtn, 2);
    issBtnGrid.Children().Append(packedM2ApproveMoveBtn);

    packedM2ReconcileHeadBtn = button(hstring(packed_m2_tr(L"Reconcile Head", L"对账保留提交头")));
    packedM2ReconcileHeadBtn.HorizontalAlignment(HorizontalAlignment::Stretch);
    Automation::AutomationProperties::SetAutomationId(packedM2ReconcileHeadBtn, L"Marker2ReconcileHeadBtn");
    packedM2ReconcileHeadBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_resolve(L"reconcile-committed-head", false); });
    Grid::SetColumn(packedM2ReconcileHeadBtn, 3);
    issBtnGrid.Children().Append(packedM2ReconcileHeadBtn);

    issueSec.Children().Append(issBtnGrid);
    auto issueCard = card(issueSec);
    issueCard.Visibility(isDesktop ? Visibility::Visible : Visibility::Collapsed);
    root.Children().Append(issueCard);

    // 6. Historical Tombstones & Recovery
    StackPanel tombSec;
    tombSec.Spacing(8);
    auto tombHeading = packed_m2_tr(
        L"Historical Logical-Delete Tombstones (Old Data Packs Retained & Recoverable)",
        L"历史逻辑删除墓碑（旧 Data Pack 历史完整保留，可随时恢复）");
    tombSec.Children().Append(raw_text(hstring(tombHeading), 15, true));
    packedM2TombstoneList = packed_m2_make_list_view(115, L"Marker2TombstoneList", tombHeading);
    packedM2TombstoneList.SelectionChanged([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_update_button_states(); });
    tombSec.Children().Append(packedM2TombstoneList);

    packedM2RestoreTombBtn = button(hstring(packed_m2_tr(L"Restore Selected File from Tombstone History", L"从历史墓碑恢复选中文件至工作区")));
    Automation::AutomationProperties::SetAutomationId(packedM2RestoreTombBtn, L"Marker2RestoreTombstoneBtn");
    packedM2RestoreTombBtn.Click([weak](auto&&, auto&&) { if (auto self = weak.get(); self && !self->quitting) self->packed_m2_trigger_resolve(L"restore-tombstone", true); });
    tombSec.Children().Append(packedM2RestoreTombBtn);
    auto tombCard = card(tombSec);
    tombCard.Visibility(isDesktop ? Visibility::Visible : Visibility::Collapsed);
    root.Children().Append(tombCard);

    ScrollViewer sv;
    sv.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    sv.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    sv.Content(root);
    settings.Content(sv);
    packed_m2_bind_window_chrome(sv);
    packed_m2_update_button_states();

    if (!packedM2Timer) {
        packedM2Timer = settings.DispatcherQueue().CreateTimer();
        packedM2Timer.Interval(std::chrono::milliseconds(2500));
        packedM2Timer.Tick([weak](auto&&, auto&&) {
            if (auto self = weak.get()) {
                self->packed_m2_refresh_status(true);
            }
        });
    }
    packedM2Timer.Start();
}

void open_managed_packed_window() {
    settings = Window();
    settings.Title(hstring(packed_m2_window_title()));
    settings.SystemBackdrop(MicaBackdrop());
    fit_settings(settings, 1020, 820);
    auto weak = get_weak();
    settings.AppWindow().Closing([weak](auto&&, auto const& args) {
        if (auto self = weak.get(); self && self->packedM2Busy) {
            args.Cancel(true);
            self->packed_m2_set_status(self->packed_m2_tr(L"Wait for the active Marker2 operation to finish.", L"请等待当前 Marker2 认证操作完成。"));
        }
    });
    settings.Closed([weak](auto&&, auto&&) {
        if (auto self = weak.get()) {
            self->quitting = true;
            if (self->packedM2Timer) self->packedM2Timer.Stop();
            self->packed_m2_tray_destroy();
            if (self->packedM2MasterBox) self->packedM2MasterBox.Password(L"");
            if (self->packedM2ConfirmBox) self->packedM2ConfirmBox.Password(L"");
            if (self->packedM2ReauthBox) self->packedM2ReauthBox.Password(L"");
        }
        Application::Current().Exit();
    });

    auto makeCloseBtn = [&]() {
        auto close = button(hstring(packed_m2_tr(L"Close", L"关闭")));
        close.Click([weak](auto&&, auto&&) {
            if (auto self = weak.get(); self && !self->packedM2Busy && self->settings) {
                self->settings.Close();
            }
        });
        return close;
    };

    auto route = managed_packed_desktop_route::classify(
        packed_marker2_presence(profileId),
        profile_is_managed_manual(profileId));
    if (route == managed_packed_desktop_route::Route::incompatible) {
        StackPanel err;
        err.Padding({24, 20, 24, 20});
        err.Spacing(12);
        err.Children().Append(raw_text(hstring(packed_m2_tr(
            L"Incompatible or Unverified Marker2 Profile",
            L"不兼容或无法核实的 Marker2 配置")), 20, true));
        err.Children().Append(raw_text(hstring(packed_m2_tr(
            L"This profile conflicts with a V1 ManagedLocal marker or could not be read cleanly. No ordinary or V1 fallback will run.",
            L"此配置与旧版 V1 标记冲突或无法安全读取。已严格拒绝回退至普通同步或 V1 仓库。")), 14));
        err.Children().Append(makeCloseBtn());
        settings.Content(err);
        packed_m2_bind_window_chrome(err);
        settings.Activate();
        return;
    }

    if (route == managed_packed_desktop_route::Route::marker2_requires_owner) {
        try {
            auto rec = packed_m2_parse_record(load_setting(packedM2RecordValueName), profileId);
            if (!packed_m2_dirs_intact(rec)) {
                throw std::runtime_error("Marker2 bound directories missing or replaced");
            }
            packedM2Record = std::move(rec);
            packed_m2_render_dashboard();
            settings.Activate();
            // Refresh authenticated status ONLY — never implicitly restart a Stopped task!
            packed_m2_refresh_status(false);
            return;
        } catch (...) {
            StackPanel err;
            err.Padding({24, 20, 24, 20});
            err.Spacing(12);
            err.Children().Append(raw_text(hstring(packed_m2_tr(
                L"Marker2 Profile Held (Owner Verification Failed)",
                L"Marker2 配置已保护性挂起（Owner 绑定校验未通过）")), 20, true));
            err.Children().Append(raw_text(hstring(packed_m2_tr(
                L"The saved Marker2 configuration or bound directories could not be verified. Existing data has been preserved without opening a connection.",
                L"无法验证已保存的 Marker2 配置或绑定目录。已保留原有数据，未建立连接。")), 14));
            err.Children().Append(makeCloseBtn());
            settings.Content(err);
            packed_m2_bind_window_chrome(err);
            settings.Activate();
            return;
        }
    }

    if (managedPackedSetupRequested && !profile_exists(profileId)) {
        packed_m2_render_setup();
        settings.Activate();
        return;
    }

    StackPanel err;
    err.Padding({24, 20, 24, 20});
    err.Spacing(12);
    err.Children().Append(raw_text(hstring(packed_m2_tr(
        L"Choose an unused lowercase profile name to enroll a new Marker2 workspace.",
        L"请使用全新的小写配置名称创建独立的 Marker2 工作区。")), 15));
    err.Children().Append(makeCloseBtn());
    settings.Content(err);
    packed_m2_bind_window_chrome(err);
    settings.Activate();
}

winrt::fire_and_forget refresh_packed_m2_entry() {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (packedM2EntryChecking || !packedM2AddButton || !packedM2EntryHint) co_return;
    packedM2EntryChecking = true;
    auto btn = packedM2AddButton;
    auto hint = packedM2EntryHint;
    btn.IsEnabled(false);
    btn.Visibility(Visibility::Collapsed);
    co_await winrt::resume_background();
    auto probeOut = packed_m2_invoke_cli(fs::path(local_app_data()), L"desktop-capabilities", L"", false, 15000);
    bool supported = probeOut.ok && probeOut.rawJson.find("\"managed_packed_marker2_desktop\":true") != std::string::npos;
    co_await ui;
    packedM2EntryChecking = false;
    if (quitting || btn != packedM2AddButton || hint != packedM2EntryHint) co_return;
    btn.IsEnabled(supported);
    btn.Visibility(supported ? Visibility::Visible : Visibility::Collapsed);
    hint.Text(hstring(supported
        ? packed_m2_tr(L"Marker2 continuous directory Data Pack is supported (independent owner + DPAPI grant).", L"支持 Marker2 同目录小文件 Data Pack 持续聚合（独立控制边界 + 专属 DPAPI 凭据）。")
        : packed_m2_tr(L"Marker2 Data Pack Desktop capability unconfirmed in companion.", L"配套程序尚未确认 Marker2 Data Pack 桌面能力。")));
}

winrt::fire_and_forget open_new_packed_m2_profile(std::wstring id, Button action) {
    auto lifetime = get_strong();
    winrt::apartment_context ui;
    if (!managed_master_cache::valid_profile(id) || profile_exists(id)) {
        settings_message(packed_m2_tr(L"Choose a unique new lowercase profile name.", L"请选择未使用的小写配置名称。"), 2);
        co_return;
    }
    action.IsEnabled(false);
    co_await winrt::resume_background();
    auto probeOut = packed_m2_invoke_cli(fs::path(local_app_data()), L"desktop-capabilities", L"", false, 15000);
    bool supported = probeOut.ok && probeOut.rawJson.find("\"managed_packed_marker2_desktop\":true") != std::string::npos;
    co_await ui;
    action.IsEnabled(supported);
    if (!supported) {
        settings_message(packed_m2_tr(L"Companion has not confirmed Marker2 Data Pack Desktop support.", L"配套程序未确认支持 Marker2 Data Pack 桌面能力。"), 2);
        co_return;
    }
    if (profile_exists(id)) {
        settings_message(packed_m2_tr(L"Profile name is already in use.", L"该配置名称已被占用。"), 2);
        co_return;
    }
    try {
        open_packed_marker2_profile(id, true);
    } catch (...) {
        settings_message(packed_m2_tr(L"Could not open new Marker2 profile window.", L"无法打开新的 Marker2 工作区设置窗口。"), 2);
    }
}
