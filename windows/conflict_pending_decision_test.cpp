// Standalone x64 MSVC C++20 compile-time & runtime contract test for:
//   1. windows/conflict_pending_decision_route.h (pure C++20, zero WinUI deps)
//   2. windows/conflict_pending_decision_ui.h (optional WinRT/WinUI 3 header
//      compilation verification fixture when CLOUDSYNC_VERIFY_CONFLICT_DECISION_UI_HEADER
//      is defined).
//
// Build & run standalone contract test:
//   cl /nologo /std:c++20 /EHsc /utf-8 /W4 /WX /UNDEBUG conflict_pending_decision_test.cpp
//
// Verify WinRT/WinUI 3 header compilation (0 errors, 0 warnings):
//   cl /nologo /std:c++20 /EHsc /utf-8 /W4 /WX /UNDEBUG /DUNICODE /D_UNICODE /DNOMINMAX
//      /DWIN32_LEAN_AND_MEAN /DCLOUDSYNC_VERIFY_CONFLICT_DECISION_UI_HEADER
//      /I<winapp-include> /c conflict_pending_decision_test.cpp

#include "conflict_pending_decision_route.h"

#include <cassert>
#include <cstdio>
#include <string>
#include <string_view>

using namespace conflict_pending_decision_route;

namespace {

// ============================================================================
// 1. Compile-Time Contract Verification (static_assert)
// ============================================================================

constexpr bool safety_invariants_hold(DecisionRoute const& d) noexcept {
    return !d.allow_blind_auto_retry &&
           !d.allow_silent_index_delete &&
           !d.implies_global_sync_success &&
           d.requires_settle_confirmation;
}

constexpr WorkspaceFacts make_healthy_facts() noexcept {
    WorkspaceFacts f{};
    f.panel_status_state = state_synced_value;
    f.workspace_running = true;
    f.has_local_root = true;
    f.has_state_dir = true;
    f.supports_version_history = true;
    f.exact_companion_pair = true;
    return f;
}

// 1a. Healthy / normal synced state -> panel Collapsed, zero actions
constexpr auto r_healthy = classify(make_healthy_facts());
static_assert(r_healthy.situation == SituationKind::none);
static_assert(!r_healthy.panel_visible);
static_assert(!r_healthy.is_protective_hold);
static_assert(!r_healthy.allow_open_local_folder);
static_assert(!r_healthy.allow_view_restore_history);
static_assert(!r_healthy.allow_readonly_recheck);
static_assert(!r_healthy.allow_wps_inspect);
static_assert(!r_healthy.allow_wps_explicit_settle);
static_assert(safety_invariants_hold(r_healthy));

// 1b. Ordinary conflict (state_conflict) with history-capable backend (Restic/WPS)
constexpr auto r_conflict = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_conflict_value;
    return classify(f);
}();
static_assert(r_conflict.situation == SituationKind::ordinary_conflict);
static_assert(r_conflict.panel_visible);
static_assert(!r_conflict.is_protective_hold);
static_assert(r_conflict.allow_open_local_folder);
static_assert(r_conflict.allow_view_restore_history);
static_assert(r_conflict.allow_readonly_recheck);
static_assert(r_conflict.allow_open_activity_details);
static_assert(!r_conflict.allow_wps_inspect);
static_assert(!r_conflict.allow_wps_explicit_settle);
static_assert(safety_invariants_hold(r_conflict));

// 1c. Ordinary conflict without history-capable backend (e.g. Direct/Server)
constexpr auto r_conflict_no_history = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_conflict_value;
    f.supports_version_history = false;
    return classify(f);
}();
static_assert(r_conflict_no_history.situation == SituationKind::ordinary_conflict);
static_assert(r_conflict_no_history.allow_open_local_folder);
static_assert(!r_conflict_no_history.allow_view_restore_history);
static_assert(r_conflict_no_history.allow_readonly_recheck);
static_assert(safety_invariants_hold(r_conflict_no_history));

// 1d. WPS Reconcile while workspace is still running -> must stop before inspect; settle blocked
constexpr auto r_wps_running = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = true;
    f.wps_inspect_outcome = WpsInspectOutcome::pending_settle_eligible;
    return classify(f);
}();
static_assert(r_wps_running.situation == SituationKind::wps_reconcile_pending);
static_assert(r_wps_running.panel_visible);
static_assert(r_wps_running.is_protective_hold);
static_assert(r_wps_running.requires_stop_before_wps_inspect);
static_assert(r_wps_running.allow_disconnect_normal);
static_assert(!r_wps_running.allow_wps_inspect);
static_assert(!r_wps_running.allow_wps_explicit_settle);
static_assert(safety_invariants_hold(r_wps_running));

// 1e. WPS Reconcile stopped, not yet inspected -> inspect allowed, settle DENIED
constexpr auto r_wps_stopped_uninspected = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = false;
    f.wps_inspect_outcome = WpsInspectOutcome::not_inspected;
    return classify(f);
}();
static_assert(r_wps_stopped_uninspected.situation == SituationKind::wps_reconcile_pending);
static_assert(r_wps_stopped_uninspected.allow_wps_inspect);
static_assert(!r_wps_stopped_uninspected.requires_stop_before_wps_inspect);
static_assert(!r_wps_stopped_uninspected.allow_wps_explicit_settle);
static_assert(safety_invariants_hold(r_wps_stopped_uninspected));

// 1f. WPS Reconcile stopped, inspect returned no_pending / UNKNOWN / not_settleable / process_failed -> settle DENIED
constexpr auto check_wps_settle_denied = [](WpsInspectOutcome outcome) constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = false;
    f.wps_inspect_outcome = outcome;
    auto d = classify(f);
    return d.situation == SituationKind::wps_reconcile_pending &&
           d.allow_wps_inspect &&
           !d.allow_wps_explicit_settle &&
           safety_invariants_hold(d);
};
static_assert(check_wps_settle_denied(WpsInspectOutcome::not_inspected));
static_assert(check_wps_settle_denied(WpsInspectOutcome::no_pending_replacement));
static_assert(check_wps_settle_denied(WpsInspectOutcome::pending_retained_not_settleable));
static_assert(check_wps_settle_denied(WpsInspectOutcome::unknown_or_parse_error));
static_assert(check_wps_settle_denied(WpsInspectOutcome::process_failed));

// 1g. WPS Reconcile stopped, inspect returned pending_settle_eligible -> settle ADMITTED with confirmation
constexpr auto r_wps_settle_ready = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = false;
    f.wps_inspect_outcome = WpsInspectOutcome::pending_settle_eligible;
    f.wps_settle_outcome = WpsSettleOutcome::not_attempted;
    return classify(f);
}();
static_assert(r_wps_settle_ready.situation == SituationKind::wps_reconcile_pending);
static_assert(r_wps_settle_ready.allow_wps_inspect);
static_assert(r_wps_settle_ready.allow_wps_explicit_settle);
static_assert(r_wps_settle_ready.requires_settle_confirmation);
static_assert(safety_invariants_hold(r_wps_settle_ready));

// 1h. After settle succeeded OR failed_or_uncertain -> settle DENIED (no repeat without fresh inspect!)
constexpr auto r_wps_after_settled = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = false;
    f.wps_inspect_outcome = WpsInspectOutcome::pending_settle_eligible;
    f.wps_settle_outcome = WpsSettleOutcome::settled_existing_publication;
    return classify(f);
}();
static_assert(!r_wps_after_settled.allow_wps_explicit_settle);
static_assert(r_wps_after_settled.allow_wps_inspect);
static_assert(safety_invariants_hold(r_wps_after_settled));

constexpr auto r_wps_after_failed = []() constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_error_value;
    f.wps_reconcile_attention = true;
    f.workspace_running = false;
    f.wps_inspect_outcome = WpsInspectOutcome::pending_settle_eligible;
    f.wps_settle_outcome = WpsSettleOutcome::failed_or_uncertain;
    return classify(f);
}();
static_assert(!r_wps_after_failed.allow_wps_explicit_settle);
static_assert(r_wps_after_failed.allow_wps_inspect);
static_assert(safety_invariants_hold(r_wps_after_failed));

// 1i. Direct S3 / WebDAV / SFTP protective HOLDs (override conflict & suspend auto-retry / recheck)
constexpr auto check_direct_hold = [](bool s3, bool webdav, bool sftp, SituationKind expected) constexpr {
    auto f = make_healthy_facts();
    f.panel_status_state = state_conflict_value; // HOLD must take precedence over ordinary conflict
    f.direct_s3_hold = s3;
    f.direct_webdav_move_hold = webdav;
    f.direct_sftp_identity_hold = sftp;
    auto d = classify(f);
    return d.situation == expected &&
           d.panel_visible &&
           d.is_protective_hold &&
           d.allow_open_local_folder &&
           d.allow_open_activity_details &&
           d.allow_open_connection_settings &&
           d.allow_disconnect_normal &&
           !d.allow_readonly_recheck &&
           !d.allow_wps_inspect &&
           !d.allow_wps_explicit_settle &&
           safety_invariants_hold(d);
};
static_assert(check_direct_hold(true, false, false, SituationKind::direct_s3_hold));
static_assert(check_direct_hold(false, true, false, SituationKind::direct_webdav_move_hold));
static_assert(check_direct_hold(false, false, true, SituationKind::direct_sftp_identity_hold));

// 1j. WPS Sign-in attention is distinct from reconcile and never enables inspect/settle
constexpr auto r_wps_signin = []() constexpr {
    auto f = make_healthy_facts();
    f.wps_sign_in_attention = true;
    return classify(f);
}();
static_assert(r_wps_signin.situation == SituationKind::wps_sign_in_required);
static_assert(r_wps_signin.panel_visible);
static_assert(!r_wps_signin.is_protective_hold);
static_assert(r_wps_signin.allow_open_connection_settings);
static_assert(!r_wps_signin.allow_wps_inspect);
static_assert(!r_wps_signin.allow_wps_explicit_settle);
static_assert(safety_invariants_hold(r_wps_signin));

// 1k. Strict validators
constexpr std::string_view kOp64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
constexpr std::string_view kOpUpper64 = "0123456789ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef";
constexpr std::string_view kDigA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
constexpr std::string_view kDigB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
constexpr std::string_view kDigC = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

static_assert(is_valid_operation_hex(kOp64));
static_assert(is_valid_operation_hex(kOpUpper64));
static_assert(!is_valid_operation_hex("short"));
static_assert(!is_valid_operation_hex("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"));

static_assert(is_valid_digest_hex(kDigA));
static_assert(!is_valid_digest_hex(kOpUpper64)); // ordinary_file::valid_digest requires lowercase hex!
static_assert(!is_valid_digest_hex(""));

static_assert(is_valid_wps_phase_epoch("planned", 1));
static_assert(is_valid_wps_phase_epoch("directory", 2));
static_assert(is_valid_wps_phase_epoch("prepared", 3));
static_assert(is_valid_wps_phase_epoch("quarantine_armed", 4));
static_assert(is_valid_wps_phase_epoch("publish_armed", 5));
static_assert(is_valid_wps_phase_epoch("published", 6));
static_assert(!is_valid_wps_phase_epoch("published", 5));
static_assert(!is_valid_wps_phase_epoch("unknown", 6));

static_assert(is_valid_cli_path_arg(L"C:\\Users\\demo\\Sync"));
static_assert(!is_valid_cli_path_arg(L"relative\\path"));
static_assert(!is_valid_cli_path_arg(L"C:\\bad\"quote"));
static_assert(!is_valid_cli_path_arg(L"C:\\bad\nnewline"));
static_assert(is_valid_read_budget(default_wps_max_bytes));
static_assert(!is_valid_read_budget(0));
static_assert(!is_valid_read_budget(max_wps_read_budget_bytes + 1));

// ============================================================================
// 2. Runtime JSON Parser & CLI Argument Builder Contract Tests
// ============================================================================

std::string make_pending_json(
    std::string_view phase,
    std::uint64_t epoch,
    std::string_view activeStatus,
    std::string_view stageStatus,
    std::string_view origStatus,
    bool baselineCurrent,
    bool alreadyPublished,
    std::string_view provenance,
    std::string_view proposedDigestJson, // "\"<64hex>\"" or "null"
    bool inspectionOnly = true,
    bool indexMutated = false,
    bool filesMutated = false,
    bool autoRecovery = false,
    bool settlementEnabled = false) {
    std::string j = "{";
    j += "\"status\":\"pending_replacement_retained\",";
    j += "\"phase\":\""; j += phase; j += "\",";
    j += "\"path\":\"docs/report.docx\",";
    j += "\"operation\":\""; j += kOp64; j += "\",";
    j += "\"epoch\":"; j += std::to_string(epoch); j += ",";
    j += "\"root_identity\":\"vol1:root123\",";
    j += "\"state_identity\":\"vol1:state456\",";
    j += "\"pending_digest\":\""; j += kDigA; j += "\",";
    j += "\"observation_digest\":\""; j += kDigB; j += "\",";
    j += "\"proposed_baseline_digest\":"; j += proposedDigestJson; j += ",";
    j += "\"upload_history_provenance\":\""; j += provenance; j += "\",";
    j += "\"active\":{\"path\":\"C:\\\\Users\\\\demo\\\\Sync\\\\docs\\\\report.docx\",\"status\":\"";
    j += activeStatus; j += "\"},";
    j += "\"download_stage\":{\"path\":\"C:\\\\Users\\\\demo\\\\Sync\\\\docs\\\\.cloudsync-localapply-stage.tmp\",\"status\":\"";
    j += stageStatus; j += "\"},";
    j += "\"original_quarantine\":{\"path\":\"C:\\\\Users\\\\demo\\\\Sync\\\\.cloudsync\\\\wps-replace\\\\original\",\"status\":\"";
    j += origStatus; j += "\"},";
    j += "\"baseline_current\":"; j += (baselineCurrent ? "true" : "false"); j += ",";
    j += "\"already_published_candidate\":"; j += (alreadyPublished ? "true" : "false"); j += ",";
    j += "\"read_budget_used_bytes\":4096,";
    j += "\"inspection_only\":"; j += (inspectionOnly ? "true" : "false"); j += ",";
    j += "\"index_mutated\":"; j += (indexMutated ? "true" : "false"); j += ",";
    j += "\"files_mutated\":"; j += (filesMutated ? "true" : "false"); j += ",";
    j += "\"automatic_recovery\":"; j += (autoRecovery ? "true" : "false"); j += ",";
    j += "\"settlement_enabled\":"; j += (settlementEnabled ? "true" : "false"); j += ",";
    j += "\"action\":\"keep_workspace_stopped_preserve_all_paths_and_index\"";
    j += "}";
    return j;
}

std::string make_settle_json(
    std::string_view status = "settled_existing_publication",
    std::string_view op = kOp64,
    std::uint64_t epoch = 6,
    std::string_view pending = kDigA,
    std::string_view obs = kDigB,
    std::string_view proposed = kDigC,
    bool baselineUpdated = true,
    bool pendingCleared = true,
    bool indexMutated = true,
    bool filesMutated = false,
    bool providerCalled = false,
    bool autoRecovery = false) {
    std::string j = "{";
    j += "\"status\":\""; j += status; j += "\",";
    j += "\"operation\":\""; j += op; j += "\",";
    j += "\"epoch\":"; j += std::to_string(epoch); j += ",";
    j += "\"proposed_baseline_digest\":\""; j += proposed; j += "\",";
    j += "\"pending_digest\":\""; j += pending; j += "\",";
    j += "\"observation_digest\":\""; j += obs; j += "\",";
    j += "\"root_identity\":\"vol1:root123\",";
    j += "\"state_identity\":\"vol1:state456\",";
    j += "\"baseline_updated\":"; j += (baselineUpdated ? "true" : "false"); j += ",";
    j += "\"pending_cleared\":"; j += (pendingCleared ? "true" : "false"); j += ",";
    j += "\"index_mutated\":"; j += (indexMutated ? "true" : "false"); j += ",";
    j += "\"files_mutated\":"; j += (filesMutated ? "true" : "false"); j += ",";
    j += "\"files_mutated_scope\":\"workspace_data_objects_only\",";
    j += "\"provider_called\":"; j += (providerCalled ? "true" : "false"); j += ",";
    j += "\"automatic_recovery\":"; j += (autoRecovery ? "true" : "false"); j += ",";
    j += "\"read_budget_used_bytes\":4096";
    j += "}";
    return j;
}

void test_inspect_no_pending_and_unknown() {
    // Exact Rust no_pending_replacement output
    {
        auto r = parse_wps_inspect_output(
            true,
            0,
            R"({"status":"no_pending_replacement","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false})");
        assert(r.outcome == WpsInspectOutcome::no_pending_replacement);
        assert(!r.can_explicitly_settle());
        assert(!r.implies_global_sync_success());
        assert(!build_wps_settle_args(L"C:\\Work", L"C:\\State", r).has_value());
    }

    // Legacy "no_pending" token must also stay fail-closed and non-settleable
    {
        auto r = parse_wps_inspect_output(
            true,
            0,
            R"({"status":"no_pending","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false})");
        assert(r.outcome == WpsInspectOutcome::no_pending_replacement);
        assert(!r.can_explicitly_settle());
        assert(!r.implies_global_sync_success());
    }

    // UNKNOWN status -> fail-closed
    {
        auto r = parse_wps_inspect_output(
            true,
            0,
            R"({"status":"UNKNOWN","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false})");
        assert(r.outcome == WpsInspectOutcome::unknown_or_parse_error);
        assert(!r.can_explicitly_settle());
        assert(!r.implies_global_sync_success());
    }

    // Non-zero exit code -> process_failed even if stdout looks like JSON
    {
        auto r = parse_wps_inspect_output(
            false,
            1,
            R"({"status":"no_pending_replacement","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false})");
        assert(r.outcome == WpsInspectOutcome::process_failed);
        assert(!r.can_explicitly_settle());
        assert(!r.implies_global_sync_success());
    }

    // Malformed JSON / duplicate key / trailing garbage -> fail-closed
    {
        assert(parse_wps_inspect_output(true, 0, "not json").outcome == WpsInspectOutcome::unknown_or_parse_error);
        assert(parse_wps_inspect_output(true, 0, "{}").outcome == WpsInspectOutcome::unknown_or_parse_error);
        assert(parse_wps_inspect_output(true, 0, R"({"status":"no_pending_replacement","status":"no_pending_replacement","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false})").outcome == WpsInspectOutcome::unknown_or_parse_error);
        assert(parse_wps_inspect_output(true, 0, R"({"status":"no_pending_replacement","inspection_only":true,"index_mutated":false,"files_mutated":false,"automatic_recovery":false} trailing)").outcome == WpsInspectOutcome::unknown_or_parse_error);
    }
}

void test_inspect_pending_eligible_and_non_eligible() {
    const std::string quotedDigC = "\"" + std::string(kDigC) + "\"";

    // Eligible published candidate across all 3 valid provenances + preceding diagnostic line
    for (std::string_view prov : {"prior_confirmed_archive", "confirmed_archive", "exact_no_matching_revision"}) {
        std::string payload = "diag-line-ignored\n" + make_pending_json(
            "published",
            6,
            "recorded_download",
            "absent",
            "recorded_original",
            true,
            true,
            prov,
            quotedDigC);
        auto r = parse_wps_inspect_output(true, 0, payload);
        assert(r.outcome == WpsInspectOutcome::pending_settle_eligible);
        assert(r.can_explicitly_settle());
        assert(!r.implies_global_sync_success());
        assert(r.relative_path == "docs/report.docx");
        assert(r.active.path == "C:\\Users\\demo\\Sync\\docs\\report.docx");
        assert(r.epoch == 6);
        assert(r.proposed_baseline_digest == kDigC);

        auto settleArgs = build_wps_settle_args(L"C:\\Users\\demo\\Sync", L"C:\\Users\\demo\\State", r);
        assert(settleArgs.has_value());
        assert(settleArgs->find(L"wps-local-replace-settle --root \"C:\\Users\\demo\\Sync\" --state \"C:\\Users\\demo\\State\" --execute") == 0);
        assert(settleArgs->find(L" --operation ") != std::wstring::npos);
        assert(settleArgs->find(L" --epoch 6 ") != std::wstring::npos);
        assert(settleArgs->find(L" --pending-digest ") != std::wstring::npos);
        assert(settleArgs->find(L" --observation-digest ") != std::wstring::npos);
        assert(settleArgs->find(L" --proposed-baseline-digest ") != std::wstring::npos);
        assert(settleArgs->find(L"--desktop-profile") == std::wstring::npos);
        assert(settleArgs->find(L"--token") == std::wstring::npos);
        assert(settleArgs->find(L"--json") == std::wstring::npos);
    }

    // Non-settleable: publish_armed (epoch 5), not published candidate, proposed_baseline_digest = null
    {
        auto j = make_pending_json(
            "publish_armed",
            5,
            "recorded_original",
            "recorded_download",
            "absent",
            true,
            false,
            "not_published_candidate",
            "null");
        auto r = parse_wps_inspect_output(true, 0, j);
        assert(r.outcome == WpsInspectOutcome::pending_retained_not_settleable);
        assert(!r.can_explicitly_settle());
        assert(!build_wps_settle_args(L"C:\\Work", L"C:\\State", r).has_value());
    }

    // Non-settleable: published epoch 6 but upload_history_unqualified_retained & null proposed digest
    {
        auto j = make_pending_json(
            "published",
            6,
            "recorded_download",
            "absent",
            "recorded_original",
            true,
            true,
            "upload_history_unqualified_retained",
            "null");
        auto r = parse_wps_inspect_output(true, 0, j);
        assert(r.outcome == WpsInspectOutcome::pending_retained_not_settleable);
        assert(!r.can_explicitly_settle());
    }

    // Non-settleable: active file modified / stage not absent / quarantine changed / baseline drifted
    {
        auto r1 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_identity_bytes_or_stamp_changed", "absent", "recorded_original",
            true, true, "confirmed_archive", quotedDigC));
        assert(r1.outcome == WpsInspectOutcome::pending_retained_not_settleable);

        auto r2 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_download", "recorded_download", "recorded_original",
            true, true, "confirmed_archive", quotedDigC));
        assert(r2.outcome == WpsInspectOutcome::pending_retained_not_settleable);

        auto r3 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_download", "absent", "unqualified_quarantine_retained",
            true, true, "confirmed_archive", quotedDigC));
        assert(r3.outcome == WpsInspectOutcome::pending_retained_not_settleable);

        auto r4 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_download", "absent", "recorded_original",
            false, true, "confirmed_archive", quotedDigC));
        assert(r4.outcome == WpsInspectOutcome::pending_retained_not_settleable);
    }

    // Tampered safety flags or mismatched phase/epoch -> fail-closed unknown_or_parse_error
    {
        auto rBad1 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_download", "absent", "recorded_original",
            true, true, "confirmed_archive", quotedDigC,
            true, /*indexMutated=*/true, false, false, false));
        assert(rBad1.outcome == WpsInspectOutcome::unknown_or_parse_error);

        auto rBad2 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 5, "recorded_download", "absent", "recorded_original",
            true, true, "confirmed_archive", quotedDigC));
        assert(rBad2.outcome == WpsInspectOutcome::unknown_or_parse_error);

        auto rBad3 = parse_wps_inspect_output(true, 0, make_pending_json(
            "published", 6, "recorded_download", "absent", "recorded_original",
            true, true, "confirmed_archive", quotedDigC,
            true, false, false, false, /*settlementEnabled=*/true));
        assert(rBad3.outcome == WpsInspectOutcome::unknown_or_parse_error);
    }
}

void test_settle_parsing_and_cross_verification() {
    const std::string quotedDigC = "\"" + std::string(kDigC) + "\"";
    auto inspected = parse_wps_inspect_output(
        true,
        0,
        make_pending_json(
            "published", 6, "recorded_download", "absent", "recorded_original",
            true, true, "confirmed_archive", quotedDigC));
    assert(inspected.can_explicitly_settle());

    // Exact valid settlement receipt
    {
        auto s = parse_wps_settle_output(true, 0, make_settle_json(), inspected);
        assert(s.outcome == WpsSettleOutcome::settled_existing_publication);
        assert(!s.implies_global_sync_success());
        assert(s.baseline_updated && s.pending_cleared && s.index_mutated);
        assert(!s.files_mutated && !s.provider_called && !s.automatic_recovery);
    }

    // Mismatched echoed digest -> fail-closed
    {
        auto s = parse_wps_settle_output(
            true, 0,
            make_settle_json("settled_existing_publication", kOp64, 6, kDigB, kDigB, kDigC),
            inspected);
        assert(s.outcome == WpsSettleOutcome::failed_or_uncertain);
    }

    // Tampered files_mutated / provider_called / automatic_recovery -> fail-closed
    {
        auto s1 = parse_wps_settle_output(
            true, 0,
            make_settle_json("settled_existing_publication", kOp64, 6, kDigA, kDigB, kDigC, true, true, true, true, false, false),
            inspected);
        assert(s1.outcome == WpsSettleOutcome::failed_or_uncertain);

        auto s2 = parse_wps_settle_output(
            true, 0,
            make_settle_json("settled_existing_publication", kOp64, 6, kDigA, kDigB, kDigC, true, true, true, false, true, false),
            inspected);
        assert(s2.outcome == WpsSettleOutcome::failed_or_uncertain);

        auto s3 = parse_wps_settle_output(
            true, 0,
            make_settle_json("settled_existing_publication", kOp64, 6, kDigA, kDigB, kDigC, true, true, true, false, false, true),
            inspected);
        assert(s3.outcome == WpsSettleOutcome::failed_or_uncertain);
    }

    // Non-zero exit -> failed_or_uncertain
    {
        auto s = parse_wps_settle_output(false, 1, make_settle_json(), inspected);
        assert(s.outcome == WpsSettleOutcome::failed_or_uncertain);
    }
}

void test_cli_arg_builders() {
    auto inspectArgs = build_wps_inspect_args(L"C:\\Users\\demo\\Sync", L"C:\\Users\\demo\\State");
    assert(inspectArgs.has_value());
    assert(*inspectArgs == L"wps-local-replace-inspect --root \"C:\\Users\\demo\\Sync\" --state \"C:\\Users\\demo\\State\" --inspect");

    // Equal root & state rejected
    assert(!build_wps_inspect_args(L"C:\\Same", L"C:\\Same").has_value());
    // Relative / malformed paths rejected
    assert(!build_wps_inspect_args(L"relative", L"C:\\State").has_value());
    assert(!build_wps_inspect_args(L"C:\\Root\"Bad", L"C:\\State").has_value());
    // Zero read budget rejected
    assert(!build_wps_inspect_args(L"C:\\Root", L"C:\\State", 0).has_value());

    // Custom read budget formatted cleanly
    auto customBudget = build_wps_inspect_args(L"C:\\Root", L"C:\\State", 65536);
    assert(customBudget.has_value());
    assert(*customBudget == L"wps-local-replace-inspect --root \"C:\\Root\" --state \"C:\\State\" --inspect --max-bytes 65536");
}

} // namespace

// ============================================================================
// 3. Optional WinRT / WinUI 3 Header Compilation Verification Fixture
// ============================================================================
#ifdef CLOUDSYNC_VERIFY_CONFLICT_DECISION_UI_HEADER

#include <windows.h>
#ifdef GetCurrentTime
#undef GetCurrentTime
#endif
#include <algorithm>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <vector>

#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Microsoft.UI.Dispatching.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>

#include "wps_watch_diagnostic.h"
#include "s3_publication_notice.h"
#include "webdav_move_notice.h"
#include "sftp_identity_notice.h"

using namespace winrt;
using namespace Microsoft::UI::Xaml;
using namespace Microsoft::UI::Xaml::Controls;
using namespace Microsoft::UI::Xaml::Media;
namespace fs = std::filesystem;

namespace ui {
inline bool chinese() { return true; }
inline std::wstring tr(std::wstring const& s) { return s; }
inline hstring htr(wchar_t const* s) { return hstring(s); }
} // namespace ui

inline constexpr int state_synced = 0;
inline constexpr int state_syncing = 1;
inline constexpr int state_error = 2;
inline constexpr int state_offline = 3;
inline constexpr int state_paused = 4;
inline constexpr int state_permanent_error = 5;
inline constexpr int state_conflict = 6;

inline fs::path executable_dir() { return L"C:\\CloudSync"; }
inline std::wstring quote(std::wstring const& v) { return L"\"" + v + L"\""; }
inline std::vector<wchar_t> child_environment(std::wstring const&) { return {L'\0', L'\0'}; }
inline std::wstring widen_text(std::string const& value) {
    auto h = to_hstring(value);
    return std::wstring(h.c_str(), h.size());
}
inline Border card(UIElement const& body) { Border b; b.Child(body); return b; }
inline Button button(hstring const& title) { Button b; b.Content(box_value(title)); return b; }
inline TextBlock raw_text(hstring const& value, double size = 14, bool = false) {
    TextBlock t; t.Text(value); t.FontSize(size); return t;
}
inline SolidColorBrush warning_brush(ElementTheme) { return SolidColorBrush{}; }
inline void apply_accent_button(Button const&) {}
inline void apply_danger_button(Button const&, ElementTheme) {}
inline ScrollViewer dialog_scroll(UIElement const& inner, FrameworkElement const&, double = 420.0) {
    ScrollViewer sv; sv.Content(inner); return sv;
}

struct MockApp : std::enable_shared_from_this<MockApp> {
    struct WeakRef {
        std::weak_ptr<MockApp> ptr;
        std::shared_ptr<MockApp> get() const noexcept { return ptr.lock(); }
    };
    WeakRef get_weak() { return WeakRef{weak_from_this()}; }

    Window settings{nullptr};
    TextBox root{nullptr}, state{nullptr};
    Expander activityExpander{nullptr};
    HANDLE child = nullptr, sftpIdentityHoldChild = nullptr, webdavMoveHoldChild = nullptr;
    int panelStatusState = state_offline;
    std::wstring panelStatusTitle, panelStatusDetail, directFirstUseFailure;
    bool directMoveStartupHold = false;
    int connectedWorkspaceMode = -1;
    bool quitting = false, rebuilding = false, modalDialogOpen = false;
    struct ModalDialogGuard {
        bool& flag;
        bool acquired = false;
        explicit ModalDialogGuard(bool& target) noexcept : flag(target) {
            if (!flag) { flag = true; acquired = true; }
        }
        ~ModalDialogGuard() noexcept { if (acquired) flag = false; }
        explicit operator bool() const noexcept { return acquired; }
    };
    fs::path activeState, activeRoot;
    wps_startup_ui::State wpsStartup{};

    std::wstring load_setting(wchar_t const*, std::wstring fallback = {}) const { return fallback; }
    int mode() const { return 3; }
    ElementTheme settings_theme() const { return ElementTheme::Default; }
    void open_folder() {}
    void show_settings(int = 0) {}
    void settings_message(std::wstring const&, int = 0) {}
    void add_log(std::wstring const&) {}
    winrt::fire_and_forget choose_history_source(int) { co_return; }
    void stop_agent(bool) {}
    void safe(std::function<void()> f, bool = false) { f(); }

#include "conflict_pending_decision_ui.h"
};

#endif // CLOUDSYNC_VERIFY_CONFLICT_DECISION_UI_HEADER

int main() {
    test_inspect_no_pending_and_unknown();
    test_inspect_pending_eligible_and_non_eligible();
    test_settle_parsing_and_cross_verification();
    test_cli_arg_builders();
    std::puts("conflict_pending_decision_test: ALL PASS");
    return 0;
}
