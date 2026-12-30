// Included inside struct App in windows/main.cpp (R2-7 integration point).
// Self-contained Desktop companion module for Joint V3 (7-definition) Explorer
// SyncRoot lifecycle (create / status / join / stop / rearm / retire / rejoin).
//
// Security & Isolation Invariants:
// - Invokes paired `cloudsync.exe joint-v3 --state <STATE> --root <ROOT> ...`
//   via sanitized CreateProcessW with allowlisted OS env vars and restricted
//   handle inheritance (PROC_THREAD_ATTRIBUTE_HANDLE_LIST).
// - Lifecycle credentials are passed ONLY via `CLOUDSYNC_JOINT_V3_CREDENTIAL`
//   (and optional managed layout-proof master via `CLOUDSYNC_MANAGED_MASTER`)
//   environment variables, NEVER on the command line or in logs/JSON; every
//   secret buffer and child environment block is wiped with SecureZeroMemory.
// - Never mutates without explicit `execute == true` (read-only plan otherwise).
// - Parses single-line JSON output via Windows::Data::Json::JsonObject and
//   classifies lifecycle & admission via explorer_joint_v3_desktop_route::classify.
// - Strictly isolated from ordinary sync, V1/V2 auto-upgrade, and Marker2 V1.

struct JointV3ExecOutput {
    bool ok = false;
    DWORD exitCode = 1;
    std::string rawJson;
    std::wstring diag;
};

struct JointV3WorkspaceBindingView {
    std::wstring workspacePhysicalId;
    std::wstring proofKind;
    std::wstring proofStatePhysicalId;
    std::wstring bindingState;
};

struct JointV3StatusSnapshot {
    bool parsed = false;
    explorer_joint_v3_desktop_route::RouteDecision route{};
    std::wstring rawLifecyclePhase = L"unavailable";
    std::wstring durableState;
    std::wstring rootPhysicalId;
    std::wstring liveRootPhysicalId;
    std::wstring storedFqid;
    std::wstring liveFqid;
    std::wstring storedGenerationHex;
    std::wstring liveGenerationHex;
    std::wstring ownerEpochHex;
    uint64_t generationSeq = 0;
    bool credentialBound = false;
    bool liveV3Qualified = false;
    bool liveV2OrLegacyDetected = false;
    bool hasUncertainItems = false;
    uint64_t acknowledgedItemCount = 0;
    std::vector<JointV3WorkspaceBindingView> workspaceBindings;
    std::wstring diag;
};

struct JointV3JoinRequest {
    fs::path workspace;
    std::wstring proofKind = L"policy-unpacked";
    std::optional<fs::path> proofState;
    std::optional<std::wstring> relPath;
    std::optional<uint64_t> expectedGeneration;
    bool requireSplit = false;
    std::wstring baseVectorCsv;
    bool execute = false;
};

bool jointV3Busy = false;
fs::path jointV3StateDir;
fs::path jointV3SyncRoot;
JointV3StatusSnapshot jointV3LastStatus{};

// Optional WinUI control handles wired by R2-7 panel host when mounted.
TextBlock jointV3PhaseText{nullptr};
TextBlock jointV3DetailText{nullptr};
TextBlock jointV3ActionStatus{nullptr};
Button jointV3RefreshBtn{nullptr};
Button jointV3CreateBtn{nullptr};
Button jointV3JoinBtn{nullptr};
Button jointV3StopBtn{nullptr};
Button jointV3RearmBtn{nullptr};
Button jointV3RetireBtn{nullptr};
Button jointV3RejoinBtn{nullptr};
PasswordBox jointV3CredentialBox{nullptr};
PasswordBox jointV3MasterBox{nullptr};

std::wstring joint_v3_tr(wchar_t const* en, wchar_t const* zh) const {
    return ui::chinese() ? zh : en;
}

static bool joint_v3_valid_path_arg(fs::path const& p) {
    auto s = p.wstring();
    return p.is_absolute() && !s.empty() && s.size() < 32750 &&
           s.find(L'\0') == std::wstring::npos && s.find(L'"') == std::wstring::npos;
}

static bool joint_v3_valid_hex32(std::wstring_view s) {
    if (s.size() != 32) return false;
    bool anyNonZero = false;
    for (wchar_t c : s) {
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
        if (c != L'0') anyNonZero = true;
    }
    return anyNonZero;
}

static std::string joint_v3_extract_single_json_line(std::string const& raw) {
    // CLI emits one compact JSON line on stdout; trim trailing CR/LF and pick
    // the last non-empty JSON object line if diagnostic lines precede it.
    std::size_t end = raw.size();
    while (end > 0 && (raw[end - 1] == '\r' || raw[end - 1] == '\n' || raw[end - 1] == ' ' || raw[end - 1] == '\t')) {
        --end;
    }
    if (end == 0) return {};
    std::size_t lineStart = raw.rfind('\n', end - 1);
    lineStart = (lineStart == std::string::npos) ? 0 : lineStart + 1;
    while (lineStart < end && (raw[lineStart] == ' ' || raw[lineStart] == '\t' || raw[lineStart] == '\r')) {
        ++lineStart;
    }
    if (lineStart >= end || raw[lineStart] != '{') return {};
    return raw.substr(lineStart, end - lineStart);
}

static std::wstring joint_v3_opt_string(
    Windows::Data::Json::JsonObject const& obj,
    wchar_t const* key) {
    if (!obj.HasKey(key)) return {};
    auto val = obj.GetNamedValue(key);
    if (val.ValueType() != Windows::Data::Json::JsonValueType::String) return {};
    return std::wstring(val.GetString());
}

JointV3ExecOutput joint_v3_invoke_cli(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    std::wstring const& subcommandArgs,
    std::wstring_view lifecycleCredential = {},
    std::wstring_view managedMaster = {},
    DWORD timeoutMs = 120000) {
    JointV3ExecOutput out;
    if (!joint_v3_valid_path_arg(stateDir) || !joint_v3_valid_path_arg(syncRoot)) {
        out.diag = L"invalid-joint-v3-path";
        return out;
    }
    if (lifecycleCredential.find(L'\0') != std::wstring_view::npos ||
        managedMaster.find(L'\0') != std::wstring_view::npos) {
        out.diag = L"invalid-credential-nul";
        return out;
    }
    auto exe = executable_dir() / L"cloudsync.exe";
    if (!fs::is_regular_file(exe)) {
        out.diag = L"companion-cloudsync-missing";
        return out;
    }

    std::wstring cmd = quote(exe.wstring()) +
                       L" joint-v3 --state " + quote(stateDir.wstring()) +
                       L" --root " + quote(syncRoot.wstring()) +
                       L" " + subcommandArgs;

    struct VecWipe {
        std::vector<wchar_t>& v;
        ~VecWipe() {
            if (!v.empty()) SecureZeroMemory(v.data(), v.size() * sizeof(wchar_t));
        }
    };
    struct StrWipe {
        std::wstring& s;
        ~StrWipe() {
            if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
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

    auto ordinary = child_environment(L"");
    VecWipe ordinaryWipe{ordinary};
    constexpr wchar_t const* allowed[] = {
        L"SystemRoot=", L"WINDIR=", L"PATH=", L"TEMP=", L"TMP=",
        L"USERPROFILE=", L"LOCALAPPDATA=", L"APPDATA=", L"PROGRAMDATA=",
        L"SystemDrive=", L"HOMEDRIVE=", L"HOMEPATH="
    };
    std::vector<std::wstring> entries;
    EntriesWipe entriesWipe{entries};

    for (auto p = ordinary.data(); *p; p += wcslen(p) + 1) {
        if (std::any_of(std::begin(allowed), std::end(allowed), [&](auto pfx) {
                return _wcsnicmp(p, pfx, wcslen(pfx)) == 0;
            })) {
            entries.emplace_back(p);
        }
    }

    std::wstring credVar;
    StrWipe credVarWipe{credVar};
    if (!lifecycleCredential.empty()) {
        credVar = L"CLOUDSYNC_JOINT_V3_CREDENTIAL=";
        credVar.append(lifecycleCredential.data(), lifecycleCredential.size());
        entries.push_back(credVar);
    }

    std::wstring masterVar;
    StrWipe masterVarWipe{masterVar};
    if (!managedMaster.empty()) {
        masterVar = L"CLOUDSYNC_MANAGED_MASTER=";
        masterVar.append(managedMaster.data(), managedMaster.size());
        entries.push_back(masterVar);
    }

    std::sort(entries.begin(), entries.end(), [](auto const& a, auto const& b) {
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
    HandleGuard child, thread;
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
    // Wipe credential copies immediately after CreateProcessW returns.
    if (!env.empty()) SecureZeroMemory(env.data(), env.size() * sizeof(wchar_t));
    if (!credVar.empty()) SecureZeroMemory(credVar.data(), credVar.size() * sizeof(wchar_t));
    if (!masterVar.empty()) SecureZeroMemory(masterVar.data(), masterVar.size() * sizeof(wchar_t));
    for (auto& s : entries) {
        if (!s.empty()) SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
    }

    if (!started) {
        out.diag = L"child-spawn-" + std::to_wstring(spawnErr);
        return out;
    }
    child.value = pi.hProcess;
    thread.value = pi.hThread;
    CloseHandle(writer.value);
    writer.value = nullptr;

    auto deadline = GetTickCount64() + timeoutMs;
    bool timedOut = false, readFailed = false, tooLarge = false;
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
        if (out.rawJson.size() + n <= 4u * 1024u * 1024u && !tooLarge) {
            out.rawJson.append(chunk, n);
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
        const DWORD waitRc = WaitForSingleObject(child.value, 5);
        if (waitRc == WAIT_OBJECT_0) {
            // Drain any remaining buffered pipe output emitted right before exit.
            while (!readFailed && drain_available()) {}
            break;
        }
        if (waitRc == WAIT_FAILED) {
            readFailed = true;
            break;
        }
    }
    if (timedOut || readFailed) {
        TerminateProcess(child.value, 1);
        WaitForSingleObject(child.value, 3000);
    }
    DWORD code = 1;
    if (!GetExitCodeProcess(child.value, &code)) {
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
        out.diag = widen_text(out.rawJson);
        if (out.diag.size() > 360) {
            out.diag = out.diag.substr(0, 360) + L"…";
        }
    }
    return out;
}

JointV3StatusSnapshot joint_v3_parse_status_json(
    std::string const& rawOutput,
    bool exactCompanionPair,
    bool validStateAndRoot) const {
    using Json = Windows::Data::Json::JsonObject;
    using JVal = Windows::Data::Json::JsonValueType;
    JointV3StatusSnapshot snap{};
    auto line = joint_v3_extract_single_json_line(rawOutput);
    if (line.empty()) {
        snap.diag = L"empty-or-non-json-status";
        return snap;
    }
    try {
        auto j = Json::Parse(to_hstring(line));
        if (j.GetNamedNumber(L"schema", 0) != 1 ||
            j.GetNamedString(L"action", L"") != L"status") {
            snap.diag = L"unexpected-status-schema";
            return snap;
        }
        snap.rawLifecyclePhase = std::wstring(j.GetNamedString(L"lifecycle_phase", L"unavailable"));
        snap.durableState = std::wstring(j.GetNamedString(L"durable_state", L""));
        snap.rootPhysicalId = joint_v3_opt_string(j, L"root_physical_id");
        snap.liveRootPhysicalId = joint_v3_opt_string(j, L"live_root_physical_id");
        snap.storedFqid = joint_v3_opt_string(j, L"stored_fqid");
        snap.liveFqid = joint_v3_opt_string(j, L"live_fqid");
        snap.storedGenerationHex = joint_v3_opt_string(j, L"stored_generation_hex");
        snap.liveGenerationHex = joint_v3_opt_string(j, L"live_generation_hex");
        snap.ownerEpochHex = joint_v3_opt_string(j, L"owner_epoch_hex");
        snap.generationSeq = static_cast<uint64_t>(j.GetNamedNumber(L"generation_seq", 0));
        snap.credentialBound = j.GetNamedBoolean(L"credential_bound", false);
        snap.liveV3Qualified = j.GetNamedBoolean(L"live_v3_qualified", false);
        snap.liveV2OrLegacyDetected = j.GetNamedBoolean(L"live_v2_or_legacy_detected", false);
        snap.hasUncertainItems = j.GetNamedBoolean(L"has_uncertain_items", false);
        snap.acknowledgedItemCount = static_cast<uint64_t>(j.GetNamedNumber(L"acknowledged_item_count", 0));

        if (j.HasKey(L"workspace_bindings") &&
            j.GetNamedValue(L"workspace_bindings").ValueType() == JVal::Array) {
            auto arr = j.GetNamedArray(L"workspace_bindings");
            for (uint32_t i = 0; i < arr.Size(); ++i) {
                if (arr.GetAt(i).ValueType() != JVal::Object) continue;
                auto item = arr.GetObjectAt(i);
                JointV3WorkspaceBindingView view{};
                view.workspacePhysicalId = joint_v3_opt_string(item, L"workspace_physical_id");
                view.proofKind = joint_v3_opt_string(item, L"proof_kind");
                view.proofStatePhysicalId = joint_v3_opt_string(item, L"proof_state_physical_id");
                view.bindingState = joint_v3_opt_string(item, L"binding_state");
                snap.workspaceBindings.push_back(std::move(view));
            }
        }

        explorer_joint_v3_desktop_route::OwnerFacts facts{};
        facts.exact_companion_pair = exactCompanionPair;
        facts.valid_state_and_root = validStateAndRoot;
        facts.credential_bound = snap.credentialBound;
        facts.live_v3_qualified = snap.liveV3Qualified;
        facts.live_v2_or_legacy_detected = snap.liveV2OrLegacyDetected;
        facts.has_uncertain_items = snap.hasUncertainItems;
        facts.has_stored_generation = joint_v3_valid_hex32(snap.storedGenerationHex);
        facts.has_owner_epoch = joint_v3_valid_hex32(snap.ownerEpochHex);
        facts.generation_matches_live =
            facts.has_stored_generation &&
            snap.storedGenerationHex == snap.liveGenerationHex;
        facts.root_physical_matches_live =
            !snap.rootPhysicalId.empty() &&
            snap.rootPhysicalId == snap.liveRootPhysicalId;

        snap.route = explorer_joint_v3_desktop_route::classify(facts, snap.rawLifecyclePhase);
        snap.parsed = true;
        return snap;
    } catch (...) {
        snap.diag = L"status-json-parse-failed";
        snap.route = explorer_joint_v3_desktop_route::make_hold(
            explorer_joint_v3_desktop_route::LifecyclePhase::unavailable);
        return snap;
    }
}

JointV3StatusSnapshot joint_v3_inspect_status(fs::path const& stateDir, fs::path const& syncRoot) {
    bool validPaths = joint_v3_valid_path_arg(stateDir) && joint_v3_valid_path_arg(syncRoot);
    bool companionExists = fs::is_regular_file(executable_dir() / L"cloudsync.exe");
    auto exec = joint_v3_invoke_cli(stateDir, syncRoot, L"status");
    if (!exec.ok) {
        JointV3StatusSnapshot failed{};
        failed.diag = exec.diag.empty() ? L"status-command-failed" : exec.diag;
        return failed;
    }
    return joint_v3_parse_status_json(exec.rawJson, companionExists, validPaths);
}

JointV3ExecOutput joint_v3_plan_or_execute_create(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    std::wstring_view credential,
    bool execute) {
    std::wstring args = execute ? L"create --execute" : L"create";
    return joint_v3_invoke_cli(
        stateDir,
        syncRoot,
        args,
        execute ? credential : std::wstring_view{});
}

JointV3ExecOutput joint_v3_plan_or_execute_join(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    JointV3JoinRequest const& req,
    std::wstring_view managedMaster = {}) {
    JointV3ExecOutput invalid{};
    if (!joint_v3_valid_path_arg(req.workspace) ||
        !explorer_joint_v3_desktop_route::valid_proof_kind(req.proofKind)) {
        invalid.diag = L"invalid-join-request";
        return invalid;
    }
    std::wstring args = L"join --workspace " + quote(req.workspace.wstring()) +
                        L" --proof-kind " + req.proofKind;
    if (req.proofState) {
        if (!joint_v3_valid_path_arg(*req.proofState)) {
            invalid.diag = L"invalid-proof-state-path";
            return invalid;
        }
        args += L" --proof-state " + quote(req.proofState->wstring());
    }
    if (req.relPath && !req.relPath->empty()) {
        args += L" --path " + quote(*req.relPath);
    }
    if (req.expectedGeneration) {
        args += L" --generation " + std::to_wstring(*req.expectedGeneration);
    }
    if (req.requireSplit) {
        args += L" --require-split";
    }
    if (!req.baseVectorCsv.empty()) {
        args += L" --base-vector " + quote(req.baseVectorCsv);
    }
    if (req.execute) {
        args += L" --execute";
    }
    const bool needsMaster =
        req.execute && explorer_joint_v3_desktop_route::proof_kind_requires_managed_master(req.proofKind);
    return joint_v3_invoke_cli(
        stateDir,
        syncRoot,
        args,
        {},
        needsMaster ? managedMaster : std::wstring_view{});
}

JointV3ExecOutput joint_v3_plan_or_execute_stop(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    bool execute) {
    return joint_v3_invoke_cli(stateDir, syncRoot, execute ? L"stop --execute" : L"stop");
}

JointV3ExecOutput joint_v3_plan_or_execute_rearm(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    std::wstring_view expectedPreviousEpoch,
    std::wstring_view expectedGeneration,
    std::wstring_view credential,
    bool connectCheck,
    bool execute) {
    JointV3ExecOutput invalid{};
    if (!joint_v3_valid_hex32(expectedPreviousEpoch) || !joint_v3_valid_hex32(expectedGeneration)) {
        invalid.diag = L"invalid-rearm-epoch-or-generation";
        return invalid;
    }
    std::wstring args = L"rearm --expected-previous-epoch " + std::wstring(expectedPreviousEpoch) +
                        L" --expected-generation " + std::wstring(expectedGeneration);
    if (connectCheck) args += L" --connect-check";
    if (execute) args += L" --execute";
    return joint_v3_invoke_cli(
        stateDir,
        syncRoot,
        args,
        execute ? credential : std::wstring_view{});
}

JointV3ExecOutput joint_v3_plan_or_execute_retire(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    std::wstring_view expectedPreviousEpoch,
    std::wstring_view expectedGeneration,
    std::wstring_view credential,
    bool execute) {
    std::wstring args = L"retire";
    if (!expectedPreviousEpoch.empty()) {
        if (!joint_v3_valid_hex32(expectedPreviousEpoch)) {
            JointV3ExecOutput invalid{};
            invalid.diag = L"invalid-retire-epoch";
            return invalid;
        }
        args += L" --expected-previous-epoch " + std::wstring(expectedPreviousEpoch);
    }
    if (!expectedGeneration.empty()) {
        if (!joint_v3_valid_hex32(expectedGeneration)) {
            JointV3ExecOutput invalid{};
            invalid.diag = L"invalid-retire-generation";
            return invalid;
        }
        args += L" --expected-generation " + std::wstring(expectedGeneration);
    }
    if (execute) args += L" --execute";
    return joint_v3_invoke_cli(
        stateDir,
        syncRoot,
        args,
        (execute && !credential.empty()) ? credential : std::wstring_view{});
}

JointV3ExecOutput joint_v3_plan_or_execute_rejoin(
    fs::path const& stateDir,
    fs::path const& syncRoot,
    std::wstring_view expectedPreviousGeneration,
    std::wstring_view expectedPreviousEpoch,
    std::wstring_view credential,
    bool execute) {
    JointV3ExecOutput invalid{};
    if (!joint_v3_valid_hex32(expectedPreviousGeneration) || !joint_v3_valid_hex32(expectedPreviousEpoch)) {
        invalid.diag = L"invalid-rejoin-generation-or-epoch";
        return invalid;
    }
    std::wstring args = L"rejoin --expected-previous-generation " + std::wstring(expectedPreviousGeneration) +
                        L" --expected-previous-epoch " + std::wstring(expectedPreviousEpoch);
    if (execute) args += L" --execute";
    return joint_v3_invoke_cli(
        stateDir,
        syncRoot,
        args,
        execute ? credential : std::wstring_view{});
}

void joint_v3_update_button_states() {
    const bool idle = !jointV3Busy;
    const auto& r = jointV3LastStatus.route;
    if (jointV3RefreshBtn) jointV3RefreshBtn.IsEnabled(idle);
    if (jointV3CreateBtn) jointV3CreateBtn.IsEnabled(idle && r.allow_create);
    if (jointV3JoinBtn) jointV3JoinBtn.IsEnabled(idle && r.allow_join);
    if (jointV3StopBtn) jointV3StopBtn.IsEnabled(idle && r.allow_stop);
    if (jointV3RearmBtn) jointV3RearmBtn.IsEnabled(idle && r.allow_rearm);
    if (jointV3RetireBtn) jointV3RetireBtn.IsEnabled(idle && r.allow_retire);
    if (jointV3RejoinBtn) jointV3RejoinBtn.IsEnabled(idle && r.allow_rejoin);
}

std::wstring joint_v3_localize_diag(std::wstring_view diag) const {
    if (diag.empty()) return {};
    if (diag == L"invalid-joint-v3-path") {
        return joint_v3_tr(L"State or sync root path is invalid.", L"状态目录或同步根路径无效。");
    }
    if (diag == L"invalid-credential-nul") {
        return joint_v3_tr(L"Credential contains invalid characters.", L"凭据包含无效字符。");
    }
    if (diag == L"companion-cloudsync-missing") {
        return joint_v3_tr(L"Companion cloudsync.exe was not found.", L"未找到配套程序 cloudsync.exe。");
    }
    if (diag == L"child-timeout") {
        return joint_v3_tr(L"Joint V3 command timed out.", L"Joint V3 命令执行超时。");
    }
    if (diag == L"output-too-large") {
        return joint_v3_tr(L"Joint V3 command output exceeded the size limit.", L"Joint V3 命令输出超出大小限制。");
    }
    if (diag == L"pipe-failed" || diag == L"pipe-read-failed" || diag == L"nul-input-failed" ||
        diag == L"attr-size-failed" || diag == L"attr-init-failed" || diag == L"attr-update-failed") {
        return joint_v3_tr(L"Failed to communicate with the companion process.", L"与配套进程通信失败。");
    }
    if (diag.starts_with(L"child-spawn-")) {
        return joint_v3_tr(L"Failed to start cloudsync.exe.", L"无法启动配套程序 cloudsync.exe。");
    }
    if (diag == L"empty-or-non-json-status" || diag == L"unexpected-status-schema" ||
        diag == L"status-json-parse-failed") {
        return joint_v3_tr(L"Could not parse Joint V3 status response.", L"无法解析 Joint V3 状态响应。");
    }
    if (diag == L"status-command-failed") {
        return joint_v3_tr(L"Joint V3 status check did not complete.", L"Joint V3 状态检查未能完成。");
    }
    return std::wstring(diag);
}

void joint_v3_apply_status_to_ui(JointV3StatusSnapshot const& snap) {
    jointV3LastStatus = snap;
    if (jointV3PhaseText) {
        jointV3PhaseText.Text(hstring(
            explorer_joint_v3_desktop_route::phase_summary(snap.route.phase, ui::chinese())));
    }
    if (jointV3DetailText) {
        if (!snap.parsed) {
            jointV3DetailText.Text(L"");
            jointV3DetailText.Visibility(Visibility::Collapsed);
        } else {
            std::wstring detail = joint_v3_tr(L"Generation: ", L"代际序号：") + std::to_wstring(snap.generationSeq) +
                                  joint_v3_tr(L" | Ack items: ", L" | 已确认条目：") + std::to_wstring(snap.acknowledgedItemCount) +
                                  joint_v3_tr(L" | Bindings: ", L" | 已接入工作区：") + std::to_wstring(snap.workspaceBindings.size());
            if (!snap.liveFqid.empty()) {
                detail += joint_v3_tr(L"\nSync root ID: ", L"\n同步根标识：") + snap.liveFqid;
            }
            jointV3DetailText.Text(hstring(detail));
            jointV3DetailText.Visibility(Visibility::Visible);
        }
    }
    if (jointV3ActionStatus) {
        if (snap.diag.empty()) {
            jointV3ActionStatus.Text(L"");
            jointV3ActionStatus.Visibility(Visibility::Collapsed);
        } else {
            jointV3ActionStatus.Text(hstring(joint_v3_localize_diag(snap.diag)));
            jointV3ActionStatus.Visibility(Visibility::Visible);
        }
    }
    joint_v3_update_button_states();
}
