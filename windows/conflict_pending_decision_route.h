#pragma once
// Pure C++20 conflict, pending-item, and protective HOLD decision contract,
// action admission classifier, and exact WPS local-replace inspect/settle CLI
// argument & JSON response parser.
//
// Zero WinUI, WinRT, COM, Win32, filesystem, or registry dependencies.
//
// Exact paired Rust CLI contracts (src/main.rs,
// src/wps/sync/local_replace_recovery.rs,
// src/wps/sync/local_replace_settlement.rs):
// - Read-only inspection:
//     cloudsync.exe wps-local-replace-inspect --root <ROOT> --state <STATE> --inspect [--max-bytes <N>]
//   (No --json flag; never passes --desktop-profile or --token; emits compact JSON.)
// - Explicit settlement (published candidate only, after explicit user confirmation):
//     cloudsync.exe wps-local-replace-settle --root <ROOT> --state <STATE> --execute
//       --operation <64-hex> --epoch 6 --pending-digest <64-lower-hex>
//       --observation-digest <64-lower-hex> --proposed-baseline-digest <64-lower-hex>
//       [--max-bytes <N>]
//
// Hard Fail-Closed Safety Invariants:
// 1. no_pending_replacement, no_pending, UNKNOWN, parse failures, and non-zero
//    exits NEVER imply global synchronization success, NEVER permit explicit
//    settlement, NEVER trigger blind auto-retry, and NEVER silently delete the
//    workspace index.
// 2. Explicit settlement is admitted ONLY when inspect confirms exact
//    "pending_replacement_retained" at epoch 6 ("published"),
//    already_published_candidate == true, baseline_current == true,
//    active.status == "recorded_download", download_stage.status == "absent",
//    original_quarantine.status == "recorded_original", qualified provenance,
//    valid 64-hex operation and 3 valid 64-lowercase-hex digests, while the
//    workspace is stopped, and ALWAYS requires explicit double confirmation.
// 3. Even after "settled_existing_publication" succeeds, it only settles that
//    single already-published local replacement in the index (files_mutated:
//    false, provider_called: false) and NEVER implies global sync success.

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace conflict_pending_decision_route {

inline constexpr int state_synced_value = 0;
inline constexpr int state_syncing_value = 1;
inline constexpr int state_error_value = 2;
inline constexpr int state_offline_value = 3;
inline constexpr int state_paused_value = 4;
inline constexpr int state_permanent_error_value = 5;
inline constexpr int state_conflict_value = 6;

inline constexpr int mode_server_value = 0;
inline constexpr int mode_direct_value = 1;
inline constexpr int mode_restic_value = 2;
inline constexpr int mode_wps_value = 3;
inline constexpr int mode_google_drive_value = 5;
inline constexpr int mode_onedrive_value = 6;

inline constexpr std::uint64_t default_wps_max_bytes = 1073741824ull; // 1 GiB
inline constexpr std::uint64_t max_wps_read_budget_bytes = (1ull << 40);
inline constexpr std::size_t max_cli_json_bytes = 1024u * 1024u; // 1 MiB

enum class CloudProviderKind : std::uint8_t {
    other = 0,
    google_drive,
    onedrive,
};

[[nodiscard]] constexpr CloudProviderKind provider_kind_for_mode(int workspace_mode) noexcept {
    if (workspace_mode == mode_google_drive_value) return CloudProviderKind::google_drive;
    if (workspace_mode == mode_onedrive_value) return CloudProviderKind::onedrive;
    return CloudProviderKind::other;
}

[[nodiscard]] constexpr bool is_cloud_drive_mode(int workspace_mode) noexcept {
    return provider_kind_for_mode(workspace_mode) != CloudProviderKind::other;
}

enum class SituationKind : std::uint8_t {
    none = 0,
    ordinary_conflict,
    wps_reconcile_pending,
    wps_sign_in_required,
    direct_s3_hold,
    direct_webdav_move_hold,
    direct_sftp_identity_hold,
    google_drive_conflict_pending,
    onedrive_conflict_pending,
};

enum class WpsInspectOutcome : std::uint8_t {
    not_inspected = 0,
    pending_settle_eligible,
    pending_retained_not_settleable,
    no_pending_replacement,
    unknown_or_parse_error,
    process_failed,
};

enum class WpsSettleOutcome : std::uint8_t {
    not_attempted = 0,
    settled_existing_publication,
    failed_or_uncertain,
};

struct WorkspaceFacts {
    int panel_status_state = state_offline_value;
    bool wps_reconcile_attention = false;
    bool wps_sign_in_attention = false;
    bool direct_s3_hold = false;
    bool direct_webdav_move_hold = false;
    bool direct_sftp_identity_hold = false;
    bool workspace_running = false;
    bool has_local_root = false;
    bool has_state_dir = false;
    bool supports_version_history = false;
    bool exact_companion_pair = false;
    WpsInspectOutcome wps_inspect_outcome = WpsInspectOutcome::not_inspected;
    WpsSettleOutcome wps_settle_outcome = WpsSettleOutcome::not_attempted;

    // Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) conflict & .cloudsync-work archive facts.
    int workspace_mode = -1;
    bool cloud_conflict_or_pending_error = false;
    bool has_cloud_conflict_copies = false;
    bool has_cloud_work_archives = false;
    bool has_selected_conflict_item = false;
    bool selected_item_is_conflict_copy = false;
    bool selected_item_is_work_archive = false;
    bool selected_item_has_original_file = false;
    bool selected_item_has_known_original_path = false;
    bool selected_item_has_artifact_file = false;
    bool cloud_recovery_archive_review_requested = false;
};

struct DecisionRoute {
    SituationKind situation = SituationKind::none;
    bool panel_visible = false;
    bool is_protective_hold = false;

    // Ordinary conflict & shared direct actions
    bool allow_open_local_folder = false;
    bool allow_view_restore_history = false;
    bool allow_readonly_recheck = false;

    // WPS inspect / explicit settle actions
    bool allow_wps_inspect = false;
    bool requires_stop_before_wps_inspect = false;
    bool allow_wps_explicit_settle = false;
    bool requires_settle_confirmation = true;

    // Protective HOLD & review actions
    bool allow_open_activity_details = false;
    bool allow_open_connection_settings = false;
    bool allow_disconnect_normal = false;

    // Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) direct decision actions
    CloudProviderKind cloud_provider = CloudProviderKind::other;
    bool allow_open_original_file = false;
    bool allow_open_conflict_copy = false;
    bool allow_open_work_archive_folder = false;
    bool allow_safe_keep_local = false;
    bool allow_safe_keep_cloud = false;
    bool allow_copy_out_to_inspect = false;
    bool allow_open_online_recycle_bin = false;
    bool requires_stop_before_local_resolution = false;
    bool requires_local_resolution_confirmation = true;
    bool deletion_propagation_off_notice = false;

    // Hard safety invariants — MUST remain false in every route.
    bool allow_blind_auto_retry = false;
    bool allow_silent_index_delete = false;
    bool implies_global_sync_success = false;
};

[[nodiscard]] constexpr bool is_protective_hold_situation(SituationKind kind) noexcept {
    switch (kind) {
    case SituationKind::wps_reconcile_pending:
    case SituationKind::direct_s3_hold:
    case SituationKind::direct_webdav_move_hold:
    case SituationKind::direct_sftp_identity_hold:
        return true;
    case SituationKind::none:
    case SituationKind::ordinary_conflict:
    case SituationKind::wps_sign_in_required:
    case SituationKind::google_drive_conflict_pending:
    case SituationKind::onedrive_conflict_pending:
        return false;
    }
    return true;
}

[[nodiscard]] constexpr DecisionRoute classify(WorkspaceFacts const& f) noexcept {
    DecisionRoute d{};
    d.requires_settle_confirmation = true;
    d.requires_local_resolution_confirmation = true;
    d.allow_blind_auto_retry = false;
    d.allow_silent_index_delete = false;
    d.implies_global_sync_success = false;

    // 1. Highest priority: Direct protective HOLDs (SFTP identity, WebDAV MOVE, Direct S3).
    // Never auto-retry, never run blind recheck or WPS tools on Direct HOLDs.
    if (f.direct_sftp_identity_hold || f.direct_webdav_move_hold || f.direct_s3_hold) {
        if (f.direct_sftp_identity_hold) {
            d.situation = SituationKind::direct_sftp_identity_hold;
        } else if (f.direct_webdav_move_hold) {
            d.situation = SituationKind::direct_webdav_move_hold;
        } else {
            d.situation = SituationKind::direct_s3_hold;
        }
        d.panel_visible = true;
        d.is_protective_hold = true;
        d.allow_open_local_folder = f.has_local_root;
        d.allow_open_activity_details = true;
        d.allow_open_connection_settings = true;
        d.allow_disconnect_normal = f.workspace_running;
        return d;
    }

    // 2. WPS Reconciliation-Required Attention (Attention::Reconcile).
    // Requires stopped isolated workspace for inspect & settle.
    if (f.wps_reconcile_attention) {
        d.situation = SituationKind::wps_reconcile_pending;
        d.panel_visible = true;
        d.is_protective_hold = true;
        d.allow_open_local_folder = f.has_local_root;
        d.allow_open_activity_details = true;
        d.allow_disconnect_normal = f.workspace_running;
        d.requires_stop_before_wps_inspect = f.workspace_running;

        const bool stopped_and_bound =
            f.exact_companion_pair && f.has_local_root && f.has_state_dir && !f.workspace_running;
        d.allow_wps_inspect = stopped_and_bound;
        d.allow_wps_explicit_settle =
            stopped_and_bound &&
            f.wps_inspect_outcome == WpsInspectOutcome::pending_settle_eligible &&
            f.wps_settle_outcome == WpsSettleOutcome::not_attempted;
        return d;
    }

    // 3. Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) first-class conflict & recovery decision UI.
    const auto cloud_provider = provider_kind_for_mode(f.workspace_mode);
    if (cloud_provider != CloudProviderKind::other) {
        const bool error_with_archives =
            f.has_cloud_work_archives &&
            (f.panel_status_state == state_error_value ||
             f.panel_status_state == state_permanent_error_value ||
             f.cloud_recovery_archive_review_requested);
        const bool cloud_attention =
            f.panel_status_state == state_conflict_value ||
            f.cloud_conflict_or_pending_error ||
            f.has_cloud_conflict_copies ||
            error_with_archives;
        if (cloud_attention) {
            d.situation = (cloud_provider == CloudProviderKind::google_drive)
                ? SituationKind::google_drive_conflict_pending
                : SituationKind::onedrive_conflict_pending;
            d.cloud_provider = cloud_provider;
            d.panel_visible = true;
            d.is_protective_hold = false;
            d.deletion_propagation_off_notice = true;
            d.allow_open_online_recycle_bin = true;
            d.allow_open_local_folder = f.has_local_root;
            d.allow_open_activity_details = true;
            d.allow_readonly_recheck = f.has_local_root;
            d.allow_open_work_archive_folder = f.has_local_root && f.has_cloud_work_archives;
            d.allow_disconnect_normal = f.workspace_running;

            const bool selected_ready = f.has_local_root && f.has_selected_conflict_item;
            d.allow_open_original_file = selected_ready && f.selected_item_has_original_file;
            d.allow_open_conflict_copy = selected_ready && f.selected_item_has_artifact_file;
            d.allow_copy_out_to_inspect =
                selected_ready &&
                (f.selected_item_has_artifact_file || f.selected_item_has_original_file);

            const bool can_keep_local_candidate =
                selected_ready &&
                f.selected_item_has_artifact_file &&
                f.selected_item_has_known_original_path &&
                (f.selected_item_is_conflict_copy || f.selected_item_is_work_archive);
            const bool can_keep_cloud_candidate =
                selected_ready &&
                f.selected_item_is_conflict_copy &&
                f.selected_item_has_artifact_file &&
                f.selected_item_has_original_file;

            d.requires_stop_before_local_resolution =
                f.workspace_running && (can_keep_local_candidate || can_keep_cloud_candidate);
            d.allow_safe_keep_local = !f.workspace_running && can_keep_local_candidate;
            d.allow_safe_keep_cloud = !f.workspace_running && can_keep_cloud_candidate;
            return d;
        }
    }

    // 4. Ordinary sync conflict (state_conflict) for modes 0..3.
    if (f.panel_status_state == state_conflict_value) {
        d.situation = SituationKind::ordinary_conflict;
        d.panel_visible = true;
        d.is_protective_hold = false;
        d.allow_open_local_folder = f.has_local_root;
        d.allow_view_restore_history = f.supports_version_history;
        d.allow_readonly_recheck = f.exact_companion_pair && f.has_local_root;
        d.allow_open_activity_details = true;
        return d;
    }

    // 5. WPS Sign-In renewal attention (distinct from reconcile; never exposes settle).
    if (f.wps_sign_in_attention) {
        d.situation = SituationKind::wps_sign_in_required;
        d.panel_visible = true;
        d.is_protective_hold = false;
        d.allow_open_connection_settings = true;
        d.allow_open_activity_details = true;
        return d;
    }

    return d;
}

// Strict compile-time / runtime token & digest validators matching Rust:
// - operation: 64 ASCII hex digits (local_replace_recovery.rs:88, local_replace_settlement.rs:15)
// - digest: 64 lowercase ASCII hex digits (ordinary_file.rs:90)
[[nodiscard]] constexpr bool is_ascii_hex_digit(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] constexpr bool is_lower_hex_digit(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

[[nodiscard]] constexpr bool is_valid_operation_hex(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!is_ascii_hex_digit(c)) return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_valid_digest_hex(std::string_view s) noexcept {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!is_lower_hex_digit(c)) return false;
    }
    return true;
}

[[nodiscard]] constexpr std::uint64_t expected_epoch_for_phase(std::string_view phase) noexcept {
    if (phase == "planned") return 1;
    if (phase == "directory") return 2;
    if (phase == "prepared") return 3;
    if (phase == "quarantine_armed") return 4;
    if (phase == "publish_armed") return 5;
    if (phase == "published") return 6;
    return 0;
}

[[nodiscard]] constexpr bool is_valid_wps_phase_epoch(
    std::string_view phase,
    std::uint64_t epoch) noexcept {
    const auto expected = expected_epoch_for_phase(phase);
    return expected != 0 && expected == epoch;
}

[[nodiscard]] constexpr bool is_valid_observed_status(std::string_view s) noexcept {
    return s == "absent" ||
           s == "unavailable_or_nonordinary" ||
           s == "unknown_identity_retained" ||
           s == "recorded_identity_metadata_changed" ||
           s == "read_budget_exceeded" ||
           s == "recorded_identity_bytes_or_stamp_changed" ||
           s == "recorded_original" ||
           s == "recorded_download" ||
           s == "unqualified_quarantine_retained";
}

[[nodiscard]] constexpr bool is_valid_upload_history_provenance(std::string_view s) noexcept {
    return s == "prior_confirmed_archive" ||
           s == "confirmed_archive" ||
           s == "exact_no_matching_revision" ||
           s == "upload_history_unqualified_retained" ||
           s == "not_published_candidate";
}

[[nodiscard]] constexpr bool is_settleable_provenance(std::string_view s) noexcept {
    return s == "prior_confirmed_archive" ||
           s == "confirmed_archive" ||
           s == "exact_no_matching_revision";
}

[[nodiscard]] constexpr bool is_no_pending_status_token(std::string_view s) noexcept {
    return s == "no_pending_replacement" || s == "no_pending";
}

[[nodiscard]] constexpr bool is_unknown_status_token(std::string_view s) noexcept {
    return s.empty() || s == "UNKNOWN" || s == "unknown" || s == "Unknown";
}

[[nodiscard]] constexpr bool is_valid_cli_path_arg(std::wstring_view p) noexcept {
    if (p.size() < 3 || p.size() >= 32750) return false;
    const bool drive_abs =
        ((p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z')) &&
        p[1] == L':' && (p[2] == L'\\' || p[2] == L'/');
    if (!drive_abs) return false;
    for (wchar_t c : p) {
        if (c == L'\0' || c == L'"' || c == L'\r' || c == L'\n') return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_valid_read_budget(std::uint64_t max_bytes) noexcept {
    return max_bytes > 0 && max_bytes <= max_wps_read_budget_bytes;
}

struct ObservedPathState {
    std::string path;
    std::string status;
};

struct WpsInspectResult {
    WpsInspectOutcome outcome = WpsInspectOutcome::unknown_or_parse_error;
    std::string raw_status;
    std::string phase;
    std::string relative_path;
    std::string operation;
    std::uint64_t epoch = 0;
    std::string root_identity;
    std::string state_identity;
    std::string pending_digest;
    std::string observation_digest;
    std::string proposed_baseline_digest;
    std::string upload_history_provenance;
    ObservedPathState active{};
    ObservedPathState download_stage{};
    ObservedPathState original_quarantine{};
    bool baseline_current = false;
    bool already_published_candidate = false;
    std::uint64_t read_budget_used_bytes = 0;
    bool inspection_only = false;
    bool index_mutated = true;
    bool files_mutated = true;
    bool automatic_recovery = true;
    bool settlement_enabled = true;
    std::string action;
    std::string diagnostic_code;

    [[nodiscard]] constexpr bool can_explicitly_settle() const noexcept {
        return outcome == WpsInspectOutcome::pending_settle_eligible;
    }

    [[nodiscard]] constexpr bool implies_global_sync_success() const noexcept {
        return false;
    }
};

struct WpsSettleResult {
    WpsSettleOutcome outcome = WpsSettleOutcome::failed_or_uncertain;
    std::string raw_status;
    std::string operation;
    std::uint64_t epoch = 0;
    std::string pending_digest;
    std::string observation_digest;
    std::string proposed_baseline_digest;
    std::string root_identity;
    std::string state_identity;
    bool baseline_updated = false;
    bool pending_cleared = false;
    bool index_mutated = false;
    bool files_mutated = true;
    std::string files_mutated_scope;
    bool provider_called = true;
    bool automatic_recovery = true;
    std::uint64_t read_budget_used_bytes = 0;
    std::string diagnostic_code;

    [[nodiscard]] constexpr bool implies_global_sync_success() const noexcept {
        return false;
    }
};

namespace detail {

enum class JsonKind : std::uint8_t {
    null_value,
    bool_value,
    uint_value,
    string_value,
    object_value,
};

struct JsonValue {
    JsonKind kind = JsonKind::null_value;
    bool b = false;
    std::uint64_t u = 0;
    std::string s;
    std::vector<std::pair<std::string, JsonValue>> obj;

    [[nodiscard]] JsonValue const* find(std::string_view key) const noexcept {
        if (kind != JsonKind::object_value) return nullptr;
        for (auto const& kv : obj) {
            if (kv.first == key) return &kv.second;
        }
        return nullptr;
    }
};

class StrictJsonParser {
public:
    explicit StrictJsonParser(std::string_view input) noexcept : text_(input) {}

    [[nodiscard]] bool parse_root_object(JsonValue& out) {
        if (text_.empty() || text_.size() > max_cli_json_bytes) return false;
        skip_ws();
        if (!parse_object(out, 0)) return false;
        skip_ws();
        return pos_ == text_.size();
    }

private:
    static constexpr int max_depth = 4;
    std::string_view text_;
    std::size_t pos_ = 0;

    void skip_ws() noexcept {
        while (pos_ < text_.size()) {
            const char c = text_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                ++pos_;
            } else {
                break;
            }
        }
    }

    static bool append_utf8(std::string& out, std::uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
            return true;
        }
        if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        if (cp >= 0xD800u && cp <= 0xDFFFu) return false;
        if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        if (cp <= 0x10FFFFu) {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
            return true;
        }
        return false;
    }

    bool parse_hex4(std::uint32_t& out) noexcept {
        if (pos_ + 4 > text_.size()) return false;
        std::uint32_t val = 0;
        for (int i = 0; i < 4; ++i) {
            const char c = text_[pos_++];
            val <<= 4;
            if (c >= '0' && c <= '9') val |= static_cast<std::uint32_t>(c - '0');
            else if (c >= 'a' && c <= 'f') val |= static_cast<std::uint32_t>(10 + (c - 'a'));
            else if (c >= 'A' && c <= 'F') val |= static_cast<std::uint32_t>(10 + (c - 'A'));
            else return false;
        }
        out = val;
        return true;
    }

    bool parse_string(std::string& out) {
        if (pos_ >= text_.size() || text_[pos_] != '"') return false;
        ++pos_;
        out.clear();
        while (pos_ < text_.size()) {
            const unsigned char uc = static_cast<unsigned char>(text_[pos_++]);
            if (uc == '"') return true;
            if (uc < 0x20u) return false;
            if (uc != '\\') {
                out.push_back(static_cast<char>(uc));
                continue;
            }
            if (pos_ >= text_.size()) return false;
            const char esc = text_[pos_++];
            switch (esc) {
            case '"': out.push_back('"'); break;
            case '\\': out.push_back('\\'); break;
            case '/': out.push_back('/'); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                std::uint32_t cp = 0;
                if (!parse_hex4(cp)) return false;
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    if (pos_ + 2 > text_.size() || text_[pos_] != '\\' || text_[pos_ + 1] != 'u') {
                        return false;
                    }
                    pos_ += 2;
                    std::uint32_t low = 0;
                    if (!parse_hex4(low) || low < 0xDC00u || low > 0xDFFFu) return false;
                    cp = 0x10000u + (((cp - 0xD800u) << 10) | (low - 0xDC00u));
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    return false;
                }
                if (cp == 0 || !append_utf8(out, cp)) return false;
                break;
            }
            default:
                return false;
            }
        }
        return false;
    }

    bool parse_uint(std::uint64_t& out) noexcept {
        if (pos_ >= text_.size()) return false;
        const char first = text_[pos_];
        if (first < '0' || first > '9') return false;
        if (first == '0') {
            ++pos_;
            if (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') return false;
            if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
                return false;
            }
            out = 0;
            return true;
        }
        std::uint64_t val = 0;
        while (pos_ < text_.size() && text_[pos_] >= '0' && text_[pos_] <= '9') {
            const std::uint64_t digit = static_cast<std::uint64_t>(text_[pos_++] - '0');
            if (val > ((std::numeric_limits<std::uint64_t>::max)() - digit) / 10ull) {
                return false;
            }
            val = val * 10ull + digit;
        }
        if (pos_ < text_.size() && (text_[pos_] == '.' || text_[pos_] == 'e' || text_[pos_] == 'E')) {
            return false;
        }
        out = val;
        return true;
    }

    bool parse_value(JsonValue& out, int depth) {
        if (depth > max_depth) return false;
        skip_ws();
        if (pos_ >= text_.size()) return false;
        const char c = text_[pos_];
        if (c == '"') {
            out = JsonValue{};
            out.kind = JsonKind::string_value;
            return parse_string(out.s);
        }
        if (c == '{') {
            return parse_object(out, depth);
        }
        if (c == 't') {
            if (text_.substr(pos_, 4) != "true") return false;
            pos_ += 4;
            out = JsonValue{};
            out.kind = JsonKind::bool_value;
            out.b = true;
            return true;
        }
        if (c == 'f') {
            if (text_.substr(pos_, 5) != "false") return false;
            pos_ += 5;
            out = JsonValue{};
            out.kind = JsonKind::bool_value;
            out.b = false;
            return true;
        }
        if (c == 'n') {
            if (text_.substr(pos_, 4) != "null") return false;
            pos_ += 4;
            out = JsonValue{};
            out.kind = JsonKind::null_value;
            return true;
        }
        if (c >= '0' && c <= '9') {
            out = JsonValue{};
            out.kind = JsonKind::uint_value;
            return parse_uint(out.u);
        }
        return false;
    }

    bool parse_object(JsonValue& out, int depth) {
        if (depth > max_depth || pos_ >= text_.size() || text_[pos_] != '{') return false;
        ++pos_;
        out = JsonValue{};
        out.kind = JsonKind::object_value;
        skip_ws();
        if (pos_ < text_.size() && text_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (out.obj.size() >= 64) return false;
            skip_ws();
            std::string key;
            if (!parse_string(key)) return false;
            // Reject duplicate keys to prevent parser differential attacks.
            for (auto const& existing : out.obj) {
                if (existing.first == key) return false;
            }
            skip_ws();
            if (pos_ >= text_.size() || text_[pos_] != ':') return false;
            ++pos_;
            JsonValue val{};
            if (!parse_value(val, depth + 1)) return false;
            out.obj.emplace_back(std::move(key), std::move(val));
            skip_ws();
            if (pos_ >= text_.size()) return false;
            if (text_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (text_[pos_] != ',') return false;
            ++pos_;
        }
    }
};

[[nodiscard]] inline std::string_view extract_last_json_object_line(std::string_view raw) noexcept {
    std::size_t end = raw.size();
    while (end > 0 &&
           (raw[end - 1] == '\r' || raw[end - 1] == '\n' ||
            raw[end - 1] == ' ' || raw[end - 1] == '\t')) {
        --end;
    }
    if (end == 0) return {};
    const std::size_t nl = raw.rfind('\n', end - 1);
    std::size_t start = (nl == std::string_view::npos) ? 0 : nl + 1;
    while (start < end && (raw[start] == ' ' || raw[start] == '\t' || raw[start] == '\r')) {
        ++start;
    }
    if (start >= end || raw[start] != '{' || raw[end - 1] != '}') return {};
    return raw.substr(start, end - start);
}

[[nodiscard]] inline bool read_req_string(
    JsonValue const& obj,
    std::string_view key,
    std::string& out) {
    auto const* v = obj.find(key);
    if (!v || v->kind != JsonKind::string_value) return false;
    out = v->s;
    return true;
}

[[nodiscard]] inline bool read_opt_nullable_string(
    JsonValue const& obj,
    std::string_view key,
    std::string& out) {
    auto const* v = obj.find(key);
    if (!v) return false;
    if (v->kind == JsonKind::null_value) {
        out.clear();
        return true;
    }
    if (v->kind == JsonKind::string_value) {
        out = v->s;
        return true;
    }
    return false;
}

[[nodiscard]] inline bool read_req_bool(
    JsonValue const& obj,
    std::string_view key,
    bool& out) noexcept {
    auto const* v = obj.find(key);
    if (!v || v->kind != JsonKind::bool_value) return false;
    out = v->b;
    return true;
}

[[nodiscard]] inline bool read_req_uint(
    JsonValue const& obj,
    std::string_view key,
    std::uint64_t& out) noexcept {
    auto const* v = obj.find(key);
    if (!v || v->kind != JsonKind::uint_value) return false;
    out = v->u;
    return true;
}

[[nodiscard]] inline bool read_observed_path(
    JsonValue const& obj,
    std::string_view key,
    ObservedPathState& out) {
    auto const* v = obj.find(key);
    if (!v || v->kind != JsonKind::object_value) return false;
    if (!read_req_string(*v, "path", out.path) || !read_req_string(*v, "status", out.status)) {
        return false;
    }
    if (out.path.empty() || !is_valid_observed_status(out.status)) return false;
    return true;
}

[[nodiscard]] inline std::wstring quote_windows_arg(std::wstring_view raw) {
    // Match Windows CommandLineToArgvW rules: double backslashes immediately
    // preceding a quote or the closing delimiter.
    std::wstring out;
    out.reserve(raw.size() + 4);
    out.push_back(L'"');
    std::size_t backslashes = 0;
    for (wchar_t ch : raw) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            out.append(backslashes * 2 + 1, L'\\');
            out.push_back(L'"');
            backslashes = 0;
        } else {
            out.append(backslashes, L'\\');
            out.push_back(ch);
            backslashes = 0;
        }
    }
    out.append(backslashes * 2, L'\\');
    out.push_back(L'"');
    return out;
}

[[nodiscard]] inline std::wstring ascii_to_wide(std::string_view ascii) {
    std::wstring out;
    out.reserve(ascii.size());
    for (char c : ascii) {
        out.push_back(static_cast<wchar_t>(static_cast<unsigned char>(c)));
    }
    return out;
}

} // namespace detail

// Parses exact stdout from `cloudsync.exe wps-local-replace-inspect --root ... --state ... --inspect`.
// Strictly fail-closed on non-zero exit, malformed JSON, unknown status, or violated invariants.
[[nodiscard]] inline WpsInspectResult parse_wps_inspect_output(
    bool process_ok,
    std::uint32_t exit_code,
    std::string_view raw_stdout) {
    WpsInspectResult res{};
    if (!process_ok || exit_code != 0) {
        res.outcome = WpsInspectOutcome::process_failed;
        res.diagnostic_code = "non_zero_exit";
        return res;
    }

    auto const json_line = detail::extract_last_json_object_line(raw_stdout);
    if (json_line.empty()) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "empty_or_non_json";
        return res;
    }

    detail::JsonValue root{};
    detail::StrictJsonParser parser(json_line);
    if (!parser.parse_root_object(root)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "malformed_json";
        return res;
    }

    if (!detail::read_req_string(root, "status", res.raw_status)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "missing_status";
        return res;
    }

    if (is_unknown_status_token(res.raw_status)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "unknown_status";
        return res;
    }

    // Required read-only safety assertions on BOTH inspect responses.
    if (!detail::read_req_bool(root, "inspection_only", res.inspection_only) ||
        !detail::read_req_bool(root, "index_mutated", res.index_mutated) ||
        !detail::read_req_bool(root, "files_mutated", res.files_mutated) ||
        !detail::read_req_bool(root, "automatic_recovery", res.automatic_recovery)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "missing_safety_flags";
        return res;
    }

    if (!res.inspection_only || res.index_mutated || res.files_mutated || res.automatic_recovery) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "unexpected_mutation_flag";
        return res;
    }

    if (is_no_pending_status_token(res.raw_status)) {
        res.outcome = WpsInspectOutcome::no_pending_replacement;
        res.diagnostic_code = "no_pending_replacement";
        return res;
    }

    if (res.raw_status != "pending_replacement_retained") {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "unrecognized_status";
        return res;
    }

    // Parse full pending_replacement_retained payload from local_replace_recovery.rs:282-291.
    if (!detail::read_req_string(root, "phase", res.phase) ||
        !detail::read_req_string(root, "path", res.relative_path) ||
        !detail::read_req_string(root, "operation", res.operation) ||
        !detail::read_req_uint(root, "epoch", res.epoch) ||
        !detail::read_req_string(root, "root_identity", res.root_identity) ||
        !detail::read_req_string(root, "state_identity", res.state_identity) ||
        !detail::read_req_string(root, "pending_digest", res.pending_digest) ||
        !detail::read_req_string(root, "observation_digest", res.observation_digest) ||
        !detail::read_opt_nullable_string(root, "proposed_baseline_digest", res.proposed_baseline_digest) ||
        !detail::read_req_string(root, "upload_history_provenance", res.upload_history_provenance) ||
        !detail::read_observed_path(root, "active", res.active) ||
        !detail::read_observed_path(root, "download_stage", res.download_stage) ||
        !detail::read_observed_path(root, "original_quarantine", res.original_quarantine) ||
        !detail::read_req_bool(root, "baseline_current", res.baseline_current) ||
        !detail::read_req_bool(root, "already_published_candidate", res.already_published_candidate) ||
        !detail::read_req_uint(root, "read_budget_used_bytes", res.read_budget_used_bytes) ||
        !detail::read_req_bool(root, "settlement_enabled", res.settlement_enabled) ||
        !detail::read_req_string(root, "action", res.action)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "incomplete_pending_schema";
        return res;
    }

    if (res.relative_path.empty() ||
        res.root_identity.empty() ||
        res.state_identity.empty() ||
        !is_valid_wps_phase_epoch(res.phase, res.epoch) ||
        !is_valid_operation_hex(res.operation) ||
        !is_valid_digest_hex(res.pending_digest) ||
        !is_valid_digest_hex(res.observation_digest) ||
        !is_valid_upload_history_provenance(res.upload_history_provenance) ||
        res.settlement_enabled) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "invalid_pending_field";
        return res;
    }

    if (!res.proposed_baseline_digest.empty() && !is_valid_digest_hex(res.proposed_baseline_digest)) {
        res.outcome = WpsInspectOutcome::unknown_or_parse_error;
        res.diagnostic_code = "invalid_proposed_digest";
        return res;
    }

    // Exact settlement eligibility mirrors src/wps/sync/local_replace_settlement.rs:
    // phase == "published" (epoch == 6), already_published_candidate == true,
    // baseline_current == true, active == recorded_download,
    // download_stage == absent, original_quarantine == recorded_original,
    // qualified provenance, and non-empty valid proposed_baseline_digest.
    const bool settle_eligible =
        res.phase == "published" &&
        res.epoch == 6 &&
        res.already_published_candidate &&
        res.baseline_current &&
        res.active.status == "recorded_download" &&
        res.download_stage.status == "absent" &&
        res.original_quarantine.status == "recorded_original" &&
        is_settleable_provenance(res.upload_history_provenance) &&
        is_valid_digest_hex(res.proposed_baseline_digest);

    if (settle_eligible) {
        res.outcome = WpsInspectOutcome::pending_settle_eligible;
        res.diagnostic_code = "pending_settle_eligible";
    } else {
        res.outcome = WpsInspectOutcome::pending_retained_not_settleable;
        res.diagnostic_code =
            !res.already_published_candidate ? "not_published_candidate"
            : res.proposed_baseline_digest.empty() ? "missing_proposed_baseline"
            : "pending_not_settleable";
    }
    return res;
}

// Parses exact stdout from `cloudsync.exe wps-local-replace-settle ... --execute ...`
// and cross-verifies every echoed token against the reviewed inspect snapshot.
[[nodiscard]] inline WpsSettleResult parse_wps_settle_output(
    bool process_ok,
    std::uint32_t exit_code,
    std::string_view raw_stdout,
    WpsInspectResult const& reviewed) {
    WpsSettleResult res{};
    if (!reviewed.can_explicitly_settle()) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "review_not_eligible";
        return res;
    }
    if (!process_ok || exit_code != 0) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "non_zero_exit";
        return res;
    }

    auto const json_line = detail::extract_last_json_object_line(raw_stdout);
    if (json_line.empty()) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "empty_or_non_json";
        return res;
    }

    detail::JsonValue root{};
    detail::StrictJsonParser parser(json_line);
    if (!parser.parse_root_object(root)) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "malformed_json";
        return res;
    }

    if (!detail::read_req_string(root, "status", res.raw_status) ||
        res.raw_status != "settled_existing_publication" ||
        !detail::read_req_string(root, "operation", res.operation) ||
        !detail::read_req_uint(root, "epoch", res.epoch) ||
        !detail::read_req_string(root, "proposed_baseline_digest", res.proposed_baseline_digest) ||
        !detail::read_req_string(root, "pending_digest", res.pending_digest) ||
        !detail::read_req_string(root, "observation_digest", res.observation_digest) ||
        !detail::read_req_string(root, "root_identity", res.root_identity) ||
        !detail::read_req_string(root, "state_identity", res.state_identity) ||
        !detail::read_req_bool(root, "baseline_updated", res.baseline_updated) ||
        !detail::read_req_bool(root, "pending_cleared", res.pending_cleared) ||
        !detail::read_req_bool(root, "index_mutated", res.index_mutated) ||
        !detail::read_req_bool(root, "files_mutated", res.files_mutated) ||
        !detail::read_req_string(root, "files_mutated_scope", res.files_mutated_scope) ||
        !detail::read_req_bool(root, "provider_called", res.provider_called) ||
        !detail::read_req_bool(root, "automatic_recovery", res.automatic_recovery) ||
        !detail::read_req_uint(root, "read_budget_used_bytes", res.read_budget_used_bytes)) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "incomplete_or_unexpected_settle_schema";
        return res;
    }

    const bool exact_match =
        res.epoch == 6 &&
        res.operation == reviewed.operation &&
        res.pending_digest == reviewed.pending_digest &&
        res.observation_digest == reviewed.observation_digest &&
        res.proposed_baseline_digest == reviewed.proposed_baseline_digest &&
        res.root_identity == reviewed.root_identity &&
        res.state_identity == reviewed.state_identity &&
        res.baseline_updated &&
        res.pending_cleared &&
        res.index_mutated &&
        !res.files_mutated &&
        res.files_mutated_scope == "workspace_data_objects_only" &&
        !res.provider_called &&
        !res.automatic_recovery;

    if (!exact_match) {
        res.outcome = WpsSettleOutcome::failed_or_uncertain;
        res.diagnostic_code = "settle_receipt_mismatch";
        return res;
    }

    res.outcome = WpsSettleOutcome::settled_existing_publication;
    res.diagnostic_code = "settled_existing_publication";
    return res;
}

// Builds exact arguments for `cloudsync.exe` (without executable path):
//   wps-local-replace-inspect --root "<ROOT>" --state "<STATE>" --inspect [--max-bytes <N>]
[[nodiscard]] inline std::optional<std::wstring> build_wps_inspect_args(
    std::wstring_view root_dir,
    std::wstring_view state_dir,
    std::uint64_t max_bytes = default_wps_max_bytes) {
    if (!is_valid_cli_path_arg(root_dir) ||
        !is_valid_cli_path_arg(state_dir) ||
        root_dir == state_dir ||
        !is_valid_read_budget(max_bytes)) {
        return std::nullopt;
    }
    std::wstring args = L"wps-local-replace-inspect --root ";
    args += detail::quote_windows_arg(root_dir);
    args += L" --state ";
    args += detail::quote_windows_arg(state_dir);
    args += L" --inspect";
    if (max_bytes != default_wps_max_bytes) {
        args += L" --max-bytes ";
        args += std::to_wstring(max_bytes);
    }
    return args;
}

// Builds exact arguments for `cloudsync.exe` (without executable path):
//   wps-local-replace-settle --root "<ROOT>" --state "<STATE>" --execute
//     --operation <op> --epoch 6 --pending-digest <pd>
//     --observation-digest <od> --proposed-baseline-digest <pbd> [--max-bytes <N>]
[[nodiscard]] inline std::optional<std::wstring> build_wps_settle_args(
    std::wstring_view root_dir,
    std::wstring_view state_dir,
    WpsInspectResult const& inspected,
    std::uint64_t max_bytes = default_wps_max_bytes) {
    if (!inspected.can_explicitly_settle() ||
        !is_valid_cli_path_arg(root_dir) ||
        !is_valid_cli_path_arg(state_dir) ||
        root_dir == state_dir ||
        !is_valid_read_budget(max_bytes) ||
        !is_valid_operation_hex(inspected.operation) ||
        inspected.epoch != 6 ||
        !is_valid_digest_hex(inspected.pending_digest) ||
        !is_valid_digest_hex(inspected.observation_digest) ||
        !is_valid_digest_hex(inspected.proposed_baseline_digest)) {
        return std::nullopt;
    }
    std::wstring args = L"wps-local-replace-settle --root ";
    args += detail::quote_windows_arg(root_dir);
    args += L" --state ";
    args += detail::quote_windows_arg(state_dir);
    args += L" --execute --operation ";
    args += detail::ascii_to_wide(inspected.operation);
    args += L" --epoch 6 --pending-digest ";
    args += detail::ascii_to_wide(inspected.pending_digest);
    args += L" --observation-digest ";
    args += detail::ascii_to_wide(inspected.observation_digest);
    args += L" --proposed-baseline-digest ";
    args += detail::ascii_to_wide(inspected.proposed_baseline_digest);
    if (max_bytes != default_wps_max_bytes) {
        args += L" --max-bytes ";
        args += std::to_wstring(max_bytes);
    }
    return args;
}

struct BilingualCopy {
    std::wstring_view en;
    std::wstring_view zh;
};

struct SituationBannerCopy {
    BilingualCopy title;
    BilingualCopy message;
};

[[nodiscard]] constexpr SituationBannerCopy situation_banner_copy(SituationKind kind) noexcept {
    switch (kind) {
    case SituationKind::ordinary_conflict:
        return {
            {L"Sync conflict needs your decision", L"同步冲突需要您决策"},
            {L"Conflicting versions were preserved without overwriting data. Open the local folder to compare files, view and restore version history, or run a read-only recheck.",
             L"冲突版本已安全保留，不会自动覆盖文件。您可以直接打开本地同步目录对比、查看并恢复历史版本，或执行只读重新核查。"}
        };
    case SituationKind::wps_reconcile_pending:
        return {
            {L"WPS pending reconciliation requires safe review", L"WPS 待结算项需要安全核查"},
            {L"Synchronization for this workspace is paused. Original, staged, and new files and the index are retained. Stop the workspace to run read-only inspection first; explicit settlement opens only for a verified already-published item. No-pending or unknown status is not global sync success.",
             L"此工作区同步已暂停。原文件、暂存文件、新文件与索引已保留，不会自动重试或删除索引。请先停止同步后执行只读检查；仅在确认存在可结算的已发布待处理项时才开放带二次确认的显式结算。无待处理或未知状态不代表全局同步成功。"}
        };
    case SituationKind::wps_sign_in_required:
        return {
            {L"WPS sign-in needs renewal", L"WPS 登录需要续期"},
            {L"Synchronization is incomplete. Renew the WPS session in connection settings.",
             L"当前同步尚未完成，请前往连接设置重新完成 WPS 登录续期。"}
        };
    case SituationKind::direct_s3_hold:
        return {
            {L"Direct S3 protective HOLD active", L"Direct S3 保护性暂停（HOLD）已生效"},
            {L"S3 publication outcome is unresolved. Automatic retries are suspended to protect data. Preserve local and remote versions and the original index; review Activity before qualified recovery.",
             L"Direct S3 上传发布结果尚未确认，已暂停自动重试以保护数据。请保留本地与远端版本及原索引，不要删除索引；请查看活动详情后再执行受控恢复。"}
        };
    case SituationKind::direct_webdav_move_hold:
        return {
            {L"Direct WebDAV MOVE protective HOLD active", L"Direct WebDAV 移动保护性暂停（HOLD）已生效"},
            {L"WebDAV MOVE outcome is unresolved. Automatic retries are suspended to protect conflicting data. Preserve local and remote versions and the original index, and disconnect normally.",
             L"Direct WebDAV 移动结果尚未确认，已停止同步且不会自动重试。请保留本地与远端版本及原索引，可先正常断开连接并查看活动详情。"}
        };
    case SituationKind::direct_sftp_identity_hold:
        return {
            {L"Direct SFTP host identity HOLD active", L"Direct SFTP 主机身份保护性暂停（HOLD）已生效"},
            {L"SFTP server host fingerprint is unverified or changed. Connection stopped before sign-in with no automatic trust change. Verify the fingerprint independently and update known_hosts in settings.",
             L"SFTP 服务器指纹未验证或已变更，已在登录前停止连接且不会自动信任。请独立核实主机指纹后，前往连接设置更新已验证的 known_hosts 文件。"}
        };
    case SituationKind::google_drive_conflict_pending:
        return {
            {L"Google Drive conflict or retained copy needs your decision", L"Google Drive 冲突或保留副本需要您决策"},
            {L"Conflicting versions and .cloudsync-work retained local copies were preserved without overwriting data. Inspect files in Explorer or choose a safe local resolution (replaced files are archived into .cloudsync-work, never silently deleted). Desktop keeps deletion propagation OFF — use Google Drive Trash online for cloud deletion recovery.",
             L"冲突版本与 .cloudsync-work 中的保留本地副本均已安全保留，不会自动覆盖或静默删除。请在资源管理器中核对文件，或选择安全的本地决策（被替换文件会先归档到 .cloudsync-work）。桌面端默认关闭删除传播；如需恢复云端已删除文件，请在线前往 Google Drive 回收站。"}
        };
    case SituationKind::onedrive_conflict_pending:
        return {
            {L"OneDrive conflict copy or recovery archive needs your decision", L"OneDrive 冲突副本或恢复归档需要您决策"},
            {L"OneDrive preserved conflicting edits as conflict copies and retained previous local versions under .cloudsync-work\\onedrive-previous-<id>\\. Compare files in Explorer or choose a safe local resolution (replaced files are archived into .cloudsync-work, never silently deleted). Desktop keeps deletion propagation OFF — use OneDrive Recycle Bin online for cloud deletion recovery.",
             L"OneDrive 已将冲突修改保留为冲突副本，并将覆盖前的本地版本归档在 .cloudsync-work\\onedrive-previous-<id>\\。请在资源管理器中对比文件，或选择安全的本地决策（被替换文件会先归档到 .cloudsync-work）。桌面端默认关闭删除传播；如需恢复云端已删除文件，请在线前往 OneDrive 回收站。"}
        };
    case SituationKind::none:
        return {{L"", L""}, {L"", L""}};
    }
    return {{L"", L""}, {L"", L""}};
}

// ============================================================================
// Mode 5 (Google Drive) & Mode 6 (Microsoft OneDrive) Safe Path Guards,
// Conflict Copy / .cloudsync-work Archive Classifiers & Resolution Planners
// ============================================================================

inline constexpr std::wstring_view work_dir_name = L".cloudsync-work";
inline constexpr std::wstring_view onedrive_recycle_bin_url =
    L"https://onedrive.live.com/?id=root&qt=recyclebin";
inline constexpr std::wstring_view google_drive_trash_url =
    L"https://drive.google.com/drive/trash";

[[nodiscard]] constexpr std::wstring_view provider_online_recycle_url(
    CloudProviderKind provider) noexcept {
    switch (provider) {
    case CloudProviderKind::onedrive:
        return onedrive_recycle_bin_url;
    case CloudProviderKind::google_drive:
        return google_drive_trash_url;
    case CloudProviderKind::other:
        return L"";
    }
    return L"";
}

[[nodiscard]] constexpr BilingualCopy provider_deletion_off_notice(
    CloudProviderKind provider) noexcept {
    switch (provider) {
    case CloudProviderKind::onedrive:
        return {
            L"Deletion propagation is OFF in Desktop: local deletions never remove OneDrive cloud files, and cloud deletions never remove local files. If you need to restore a file deleted online, open the OneDrive Recycle Bin in your browser. Local replaced/previous versions stay in .cloudsync-work\\onedrive-previous-<id>\\.",
            L"桌面端保持「关闭删除传播」：本地删除不会删除 OneDrive 云端文件，云端删除也不会移除本地文件。如需恢复云端已删除文件，请在线打开 OneDrive 回收站；本地被覆盖的旧版本保留在 .cloudsync-work\\onedrive-previous-<id>\\。"
        };
    case CloudProviderKind::google_drive:
        return {
            L"Deletion propagation is OFF in Desktop: local deletions never trash Google Drive cloud files, and remote Trash never removes local files. If you need to restore a file trashed online, open Google Drive Trash in your browser. Retained local copies stay in .cloudsync-work\\drive-backup-<id>.",
            L"桌面端保持「关闭删除传播」：本地删除不会将 Google Drive 云端文件移入回收站，云端移入回收站也不会移除本地文件。如需恢复云端已删除文件，请在线打开 Google Drive 回收站；本地保留副本位于 .cloudsync-work\\drive-backup-<id>。"
        };
    case CloudProviderKind::other:
        return {L"", L""};
    }
    return {L"", L""};
}

namespace cloud_detail {

[[nodiscard]] constexpr wchar_t ascii_lower(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}

[[nodiscard]] constexpr bool ascii_iequals(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}

[[nodiscard]] constexpr bool ascii_icontains(std::wstring_view haystack, std::wstring_view needle) noexcept {
    if (needle.empty()) return true;
    if (needle.size() > haystack.size()) return false;
    for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        bool match = true;
        for (std::size_t j = 0; j < needle.size(); ++j) {
            if (ascii_lower(haystack[i + j]) != ascii_lower(needle[j])) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

[[nodiscard]] constexpr bool is_path_sep(wchar_t c) noexcept {
    return c == L'/' || c == L'\\';
}

[[nodiscard]] constexpr bool is_windows_reserved_device_name(std::wstring_view seg) noexcept {
    std::wstring_view stem = seg;
    const auto dot = seg.find(L'.');
    if (dot != std::wstring_view::npos) {
        stem = seg.substr(0, dot);
    }
    if (stem.size() == 3) {
        return ascii_iequals(stem, L"CON") ||
               ascii_iequals(stem, L"PRN") ||
               ascii_iequals(stem, L"AUX") ||
               ascii_iequals(stem, L"NUL");
    }
    if (stem.size() == 4) {
        const wchar_t last = stem[3];
        if (last >= L'1' && last <= L'9') {
            return ascii_iequals(stem.substr(0, 3), L"COM") ||
                   ascii_iequals(stem.substr(0, 3), L"LPT");
        }
    }
    return false;
}

[[nodiscard]] constexpr bool is_safe_segment(std::wstring_view seg) noexcept {
    if (seg.empty() || seg.size() > 255) return false;
    if (seg == L"." || seg == L"..") return false;
    if (seg.back() == L' ' || seg.back() == L'.') return false;
    if (is_windows_reserved_device_name(seg)) return false;
    for (wchar_t c : seg) {
        if (c < 0x20 || c == L'<' || c == L'>' || c == L':' ||
            c == L'"' || c == L'/' || c == L'\\' || c == L'|' ||
            c == L'?' || c == L'*') {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline std::wstring normalize_rel_slashes(std::wstring_view rel) {
    std::wstring out;
    out.reserve(rel.size());
    for (wchar_t c : rel) {
        out.push_back(c == L'\\' ? L'/' : c);
    }
    return out;
}

[[nodiscard]] inline std::wstring join_windows_path(std::wstring_view base, std::wstring_view rel) {
    while (!base.empty() && is_path_sep(base.back())) {
        base.remove_suffix(1);
    }
    std::wstring out;
    out.reserve(base.size() + 1 + rel.size());
    for (wchar_t c : base) {
        out.push_back(c == L'/' ? L'\\' : c);
    }
    out.push_back(L'\\');
    for (wchar_t c : rel) {
        out.push_back(c == L'/' ? L'\\' : c);
    }
    return out;
}

} // namespace cloud_detail

[[nodiscard]] constexpr bool is_valid_32_hex(std::wstring_view s) noexcept {
    if (s.size() != 32) return false;
    for (wchar_t c : s) {
        const bool ok =
            (c >= L'0' && c <= L'9') ||
            (c >= L'a' && c <= L'f') ||
            (c >= L'A' && c <= L'F');
        if (!ok) return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_valid_archive_batch_id(std::wstring_view s) noexcept {
    if (s.size() < 8 || s.size() > 64) return false;
    for (wchar_t c : s) {
        const bool ok =
            (c >= L'0' && c <= L'9') ||
            (c >= L'a' && c <= L'z') ||
            (c >= L'A' && c <= L'Z') ||
            c == L'-' || c == L'_';
        if (!ok) return false;
    }
    return true;
}

[[nodiscard]] constexpr bool is_safe_relative_workspace_path(std::wstring_view rel) noexcept {
    if (rel.empty() || rel.size() > 4096) return false;
    if (cloud_detail::is_path_sep(rel.front()) || cloud_detail::is_path_sep(rel.back())) {
        return false;
    }
    std::size_t pos = 0;
    std::size_t depth = 0;
    while (pos < rel.size()) {
        std::size_t next = pos;
        while (next < rel.size() && !cloud_detail::is_path_sep(rel[next])) {
            ++next;
        }
        const auto seg = rel.substr(pos, next - pos);
        if (!cloud_detail::is_safe_segment(seg)) return false;
        ++depth;
        if (depth > 64) return false;
        if (next == rel.size()) break;
        pos = next + 1;
    }
    return depth > 0;
}

[[nodiscard]] constexpr bool is_safe_workspace_data_rel_path(std::wstring_view rel) noexcept {
    if (!is_safe_relative_workspace_path(rel)) return false;
    std::size_t sep = 0;
    while (sep < rel.size() && !cloud_detail::is_path_sep(rel[sep])) {
        ++sep;
    }
    const auto first = rel.substr(0, sep);
    return !cloud_detail::ascii_iequals(first, work_dir_name);
}

[[nodiscard]] constexpr bool is_path_strictly_inside_root(
    std::wstring_view root_dir,
    std::wstring_view candidate_path) noexcept {
    if (!is_valid_cli_path_arg(root_dir) || !is_valid_cli_path_arg(candidate_path)) {
        return false;
    }
    while (root_dir.size() > 3 && cloud_detail::is_path_sep(root_dir.back())) {
        root_dir.remove_suffix(1);
    }
    while (candidate_path.size() > 3 && cloud_detail::is_path_sep(candidate_path.back())) {
        candidate_path.remove_suffix(1);
    }
    if (candidate_path.size() <= root_dir.size()) return false;

    for (std::size_t i = 0; i < root_dir.size(); ++i) {
        const wchar_t a = cloud_detail::is_path_sep(root_dir[i])
            ? L'\\'
            : cloud_detail::ascii_lower(root_dir[i]);
        const wchar_t b = cloud_detail::is_path_sep(candidate_path[i])
            ? L'\\'
            : cloud_detail::ascii_lower(candidate_path[i]);
        if (a != b) return false;
    }

    std::size_t rel_start = root_dir.size();
    if (root_dir.size() > 3) {
        if (!cloud_detail::is_path_sep(candidate_path[rel_start])) return false;
        ++rel_start;
    }
    if (rel_start >= candidate_path.size()) return false;
    return is_safe_relative_workspace_path(candidate_path.substr(rel_start));
}

[[nodiscard]] constexpr bool is_cloud_provider_conflict_or_pending_detail(
    CloudProviderKind provider,
    std::wstring_view detail) noexcept {
    if (detail.empty()) return false;
    if (provider == CloudProviderKind::google_drive) {
        return cloud_detail::ascii_icontains(detail, L"content conflict") ||
               cloud_detail::ascii_icontains(detail, L"both versions retained") ||
               cloud_detail::ascii_icontains(detail, L"file and directory conflict") ||
               cloud_detail::ascii_icontains(detail, L"local deletion conflicts with remote change") ||
               cloud_detail::ascii_icontains(detail, L"remote removal conflicts with local change") ||
               cloud_detail::ascii_icontains(detail, L"conflicting google drive moves") ||
               cloud_detail::ascii_icontains(detail, L"removal conflicts with move") ||
               cloud_detail::ascii_icontains(detail, L"move conflicts with an edit") ||
               cloud_detail::ascii_icontains(detail, L"google drive name collision") ||
               cloud_detail::ascii_icontains(detail, L"drive local apply unresolved") ||
               cloud_detail::ascii_icontains(detail, L"retained for recovery") ||
               cloud_detail::ascii_icontains(detail, L"unsupported native google object collides") ||
               cloud_detail::ascii_icontains(detail, L"synchronized folder was replaced");
    }
    if (provider == CloudProviderKind::onedrive) {
        return cloud_detail::ascii_icontains(detail, L"onedrive conflict") ||
               cloud_detail::ascii_icontains(detail, L"onedrive case collision") ||
               cloud_detail::ascii_icontains(detail, L"onedrive file/directory conflict") ||
               cloud_detail::ascii_icontains(detail, L"onedrive file type changed") ||
               cloud_detail::ascii_icontains(detail, L"onedrive move collision") ||
               cloud_detail::ascii_icontains(detail, L"publication failed, original retained") ||
               cloud_detail::ascii_icontains(detail, L"folder changed, retained at") ||
               cloud_detail::ascii_icontains(detail, L"moved into an excluded path") ||
               cloud_detail::ascii_icontains(detail, L"directory move crosses an exclusion");
    }
    return false;
}

enum class CloudArtifactKind : std::uint8_t {
    none = 0,
    onedrive_conflict_copy,              // <name> (OneDrive conflict <32-hex>)
    onedrive_work_previous_archive,      // .cloudsync-work/onedrive-previous-<32-hex>/<rel-path>
    google_drive_conflict_copy,          // <name> (Google Drive conflict <32-hex>) or (Drive conflict <32-hex>)
    google_drive_work_backup_file,       // .cloudsync-work/drive-backup-<32-hex>
    google_drive_work_previous_archive,  // .cloudsync-work/google-drive-previous-<32-hex>/<rel-path>
    conflict_decision_archive,           // .cloudsync-work/conflict-decision-archive-<id>/<rel-path>
};

struct ParsedCloudArtifact {
    CloudArtifactKind kind = CloudArtifactKind::none;
    CloudProviderKind provider = CloudProviderKind::other;
    std::wstring artifact_id;
    std::wstring original_rel_path;
    bool original_name_possibly_truncated = false;

    [[nodiscard]] constexpr bool valid() const noexcept {
        return kind != CloudArtifactKind::none;
    }

    [[nodiscard]] constexpr bool is_conflict_copy() const noexcept {
        return kind == CloudArtifactKind::onedrive_conflict_copy ||
               kind == CloudArtifactKind::google_drive_conflict_copy;
    }

    [[nodiscard]] constexpr bool is_work_archive() const noexcept {
        return kind == CloudArtifactKind::onedrive_work_previous_archive ||
               kind == CloudArtifactKind::google_drive_work_backup_file ||
               kind == CloudArtifactKind::google_drive_work_previous_archive ||
               kind == CloudArtifactKind::conflict_decision_archive;
    }
};

// Recognizes OneDrive & Google Drive conflict copies located inside the workspace data tree
// (outside .cloudsync-work).
[[nodiscard]] inline ParsedCloudArtifact parse_workspace_conflict_copy(
    CloudProviderKind provider,
    std::wstring_view rel_path) {
    ParsedCloudArtifact out{};
    if (provider == CloudProviderKind::other || !is_safe_workspace_data_rel_path(rel_path)) {
        return out;
    }

    const std::wstring normalized = cloud_detail::normalize_rel_slashes(rel_path);
    const std::size_t slash = normalized.rfind(L'/');
    const std::wstring_view parent =
        (slash == std::wstring::npos) ? std::wstring_view{} : std::wstring_view(normalized).substr(0, slash);
    const std::wstring_view leaf =
        (slash == std::wstring::npos) ? std::wstring_view(normalized) : std::wstring_view(normalized).substr(slash + 1);

    auto build_original = [&](std::wstring_view reconstructed_leaf, bool allow_truncated) -> bool {
        if (reconstructed_leaf.empty()) return false;
        std::wstring candidate;
        if (!parent.empty()) {
            candidate.append(parent);
            candidate.push_back(L'/');
        }
        candidate.append(reconstructed_leaf);
        if (is_safe_workspace_data_rel_path(candidate)) {
            out.original_rel_path = std::move(candidate);
            return true;
        }
        // OneDrive truncates names at 90 chars before appending " (OneDrive conflict <id>)";
        // if truncation fell on a trailing space/dot, keep the conflict recognized but clear
        // original_rel_path so the caller resolves via prefix match without guessing unsafe names.
        if (allow_truncated) {
            out.original_rel_path.clear();
            return true;
        }
        return false;
    };

    if (provider == CloudProviderKind::onedrive) {
        // Exact Rust format in src/onedrive/sync.rs:
        //   "{prefix}{} (OneDrive conflict {})", name.chars().take(90), new_id()
        constexpr std::wstring_view marker = L" (OneDrive conflict ";
        constexpr std::size_t suffix_len = marker.size() + 32 + 1; // marker + 32 hex + ')'
        if (leaf.size() <= suffix_len || leaf.back() != L')') return out;
        const std::size_t marker_pos = leaf.size() - suffix_len;
        if (leaf.substr(marker_pos, marker.size()) != marker) return out;
        const std::wstring_view id = leaf.substr(marker_pos + marker.size(), 32);
        if (!is_valid_32_hex(id)) return out;
        const std::wstring_view base = leaf.substr(0, marker_pos);
        if (base.empty()) return out;
        const bool maybe_truncated = (base.size() == 90);
        if (!build_original(base, maybe_truncated)) return out;
        out.kind = CloudArtifactKind::onedrive_conflict_copy;
        out.provider = CloudProviderKind::onedrive;
        out.artifact_id = std::wstring(id);
        out.original_name_possibly_truncated = maybe_truncated;
        return out;
    }

    if (provider == CloudProviderKind::google_drive) {
        constexpr std::wstring_view markers[] = {
            L" (Google Drive conflict ",
            L" (Drive conflict ",
        };
        for (std::wstring_view marker : markers) {
            const std::size_t pos = leaf.rfind(marker);
            if (pos == std::wstring_view::npos || pos == 0) continue;
            const std::size_t id_start = pos + marker.size();
            if (id_start + 33 > leaf.size()) continue;
            const std::wstring_view id = leaf.substr(id_start, 32);
            if (!is_valid_32_hex(id) || leaf[id_start + 32] != L')') continue;
            const std::wstring_view tail = leaf.substr(id_start + 33);
            std::wstring reconstructed_leaf(leaf.substr(0, pos));
            if (!tail.empty()) {
                // Allow extension suffix only (e.g. "report (Google Drive conflict <id>).docx").
                if (tail.front() != L'.' || tail.size() < 2 || tail.find(L' ') != std::wstring_view::npos) {
                    continue;
                }
                reconstructed_leaf.append(tail);
            }
            if (!build_original(reconstructed_leaf, false)) continue;
            out.kind = CloudArtifactKind::google_drive_conflict_copy;
            out.provider = CloudProviderKind::google_drive;
            out.artifact_id = std::wstring(id);
            return out;
        }
    }

    return out;
}

// Recognizes retained local recovery copies inside <root>\.cloudsync-work:
// - OneDrive: onedrive-previous-<32-hex>/<original-rel-path>
// - Google Drive: drive-backup-<32-hex> (flat file) and google-drive-previous-<32-hex>/<rel-path>
// - Shared safe resolution archive: conflict-decision-archive-<batch-id>/<rel-path>
// Ignores instance.lock, index/, google-drive-download-*, and temporary staging files.
[[nodiscard]] inline ParsedCloudArtifact parse_work_archive_entry(
    CloudProviderKind provider,
    std::wstring_view rel_inside_work) {
    ParsedCloudArtifact out{};
    if (provider == CloudProviderKind::other || !is_safe_relative_workspace_path(rel_inside_work)) {
        return out;
    }

    const std::wstring normalized = cloud_detail::normalize_rel_slashes(rel_inside_work);
    const std::size_t slash = normalized.find(L'/');
    const std::wstring_view top =
        (slash == std::wstring::npos) ? std::wstring_view(normalized) : std::wstring_view(normalized).substr(0, slash);
    const std::wstring_view rest =
        (slash == std::wstring::npos) ? std::wstring_view{} : std::wstring_view(normalized).substr(slash + 1);

    // OneDrive: .cloudsync-work/onedrive-previous-<32-hex>/<rel-path>
    constexpr std::wstring_view od_prefix = L"onedrive-previous-";
    if (provider == CloudProviderKind::onedrive &&
        top.size() == od_prefix.size() + 32 &&
        top.substr(0, od_prefix.size()) == od_prefix &&
        !rest.empty()) {
        const auto id = top.substr(od_prefix.size());
        if (is_valid_32_hex(id) && is_safe_workspace_data_rel_path(rest)) {
            out.kind = CloudArtifactKind::onedrive_work_previous_archive;
            out.provider = CloudProviderKind::onedrive;
            out.artifact_id = std::wstring(id);
            out.original_rel_path = std::wstring(rest);
            return out;
        }
    }

    // Google Drive flat retained copy: .cloudsync-work/drive-backup-<32-hex>
    constexpr std::wstring_view gd_backup_prefix = L"drive-backup-";
    if (provider == CloudProviderKind::google_drive &&
        rest.empty() &&
        top.size() == gd_backup_prefix.size() + 32 &&
        top.substr(0, gd_backup_prefix.size()) == gd_backup_prefix) {
        const auto id = top.substr(gd_backup_prefix.size());
        if (is_valid_32_hex(id)) {
            out.kind = CloudArtifactKind::google_drive_work_backup_file;
            out.provider = CloudProviderKind::google_drive;
            out.artifact_id = std::wstring(id);
            return out;
        }
    }

    // Google Drive structured archive: .cloudsync-work/google-drive-previous-<32-hex>/<rel-path>
    constexpr std::wstring_view gd_prev_prefix = L"google-drive-previous-";
    if (provider == CloudProviderKind::google_drive &&
        top.size() == gd_prev_prefix.size() + 32 &&
        top.substr(0, gd_prev_prefix.size()) == gd_prev_prefix &&
        !rest.empty()) {
        const auto id = top.substr(gd_prev_prefix.size());
        if (is_valid_32_hex(id) && is_safe_workspace_data_rel_path(rest)) {
            out.kind = CloudArtifactKind::google_drive_work_previous_archive;
            out.provider = CloudProviderKind::google_drive;
            out.artifact_id = std::wstring(id);
            out.original_rel_path = std::wstring(rest);
            return out;
        }
    }

    // Decision-archived copies created by safe local resolution:
    //   .cloudsync-work/conflict-decision-archive-<batch-id>/<rel-path>
    constexpr std::wstring_view dec_prefix = L"conflict-decision-archive-";
    if (top.size() > dec_prefix.size() &&
        top.substr(0, dec_prefix.size()) == dec_prefix &&
        !rest.empty()) {
        const auto id = top.substr(dec_prefix.size());
        if (is_valid_archive_batch_id(id) && is_safe_workspace_data_rel_path(rest)) {
            out.kind = CloudArtifactKind::conflict_decision_archive;
            out.provider = provider;
            out.artifact_id = std::wstring(id);
            out.original_rel_path = std::wstring(rest);
            return out;
        }
    }

    return out;
}

enum class LocalResolutionKind : std::uint8_t {
    keep_local_copy = 0,
    keep_cloud_copy,
    copy_out_to_inspect,
};

struct SafeLocalResolutionPlan {
    bool valid = false;
    LocalResolutionKind action = LocalResolutionKind::copy_out_to_inspect;
    bool copy_primary_instead_of_move = false;
    std::wstring primary_source_path;
    std::wstring primary_target_path;
    std::wstring archive_source_path;
    std::wstring archive_target_path;
    std::string diagnostic_code;
};

// Plans a zero-silent-data-loss local resolution for OneDrive / Google Drive.
// - Keep local copy: archives existing original (if present) into .cloudsync-work first,
//   then moves conflict copy (or copies archive file) to the original workspace path.
// - Keep cloud copy: keeps original untouched and archives the conflict copy into .cloudsync-work.
// - Copy out to inspect: copies selected artifact outside the sync root so no upload is triggered.
[[nodiscard]] inline SafeLocalResolutionPlan plan_cloud_local_resolution(
    LocalResolutionKind action,
    std::wstring_view root_dir,
    std::wstring_view artifact_rel_from_root,
    std::wstring_view original_rel_from_root,
    bool original_exists,
    bool artifact_is_work_archive,
    std::wstring_view archive_batch_id,
    std::wstring_view copy_out_dir = L"",
    std::wstring_view copy_out_leaf_name = L"") {
    SafeLocalResolutionPlan plan{};
    plan.action = action;

    if (!is_valid_cli_path_arg(root_dir)) {
        plan.diagnostic_code = "invalid_root_dir";
        return plan;
    }
    if (!is_safe_relative_workspace_path(artifact_rel_from_root)) {
        plan.diagnostic_code = "invalid_artifact_rel_path";
        return plan;
    }

    const std::wstring artifact_full =
        cloud_detail::join_windows_path(root_dir, artifact_rel_from_root);
    if (!is_path_strictly_inside_root(root_dir, artifact_full)) {
        plan.diagnostic_code = "artifact_outside_root";
        return plan;
    }

    if (action == LocalResolutionKind::copy_out_to_inspect) {
        if (!is_valid_cli_path_arg(copy_out_dir)) {
            plan.diagnostic_code = "invalid_copy_out_dir";
            return plan;
        }
        // Prevent copying inspection files back inside the synchronized workspace root.
        if (is_path_strictly_inside_root(root_dir, copy_out_dir)) {
            plan.diagnostic_code = "copy_out_inside_sync_root";
            return plan;
        }
        std::wstring_view trimmed_root = root_dir;
        std::wstring_view trimmed_out = copy_out_dir;
        while (trimmed_root.size() > 3 && cloud_detail::is_path_sep(trimmed_root.back())) {
            trimmed_root.remove_suffix(1);
        }
        while (trimmed_out.size() > 3 && cloud_detail::is_path_sep(trimmed_out.back())) {
            trimmed_out.remove_suffix(1);
        }
        if (cloud_detail::ascii_iequals(trimmed_root, trimmed_out)) {
            plan.diagnostic_code = "copy_out_equals_sync_root";
            return plan;
        }
        if (!cloud_detail::is_safe_segment(copy_out_leaf_name)) {
            plan.diagnostic_code = "invalid_copy_out_filename";
            return plan;
        }
        const std::wstring target_full =
            cloud_detail::join_windows_path(copy_out_dir, copy_out_leaf_name);
        if (!is_path_strictly_inside_root(copy_out_dir, target_full)) {
            plan.diagnostic_code = "copy_out_target_escape";
            return plan;
        }
        plan.valid = true;
        plan.copy_primary_instead_of_move = true;
        plan.primary_source_path = artifact_full;
        plan.primary_target_path = target_full;
        plan.diagnostic_code = "ok_copy_out";
        return plan;
    }

    if (!is_valid_archive_batch_id(archive_batch_id)) {
        plan.diagnostic_code = "invalid_archive_batch_id";
        return plan;
    }

    auto make_archive_target = [&](std::wstring_view rel_data_path) -> std::optional<std::wstring> {
        if (!is_safe_workspace_data_rel_path(rel_data_path)) return std::nullopt;
        std::wstring rel_archive(work_dir_name);
        rel_archive += L"\\conflict-decision-archive-";
        rel_archive.append(archive_batch_id);
        rel_archive.push_back(L'\\');
        rel_archive.append(rel_data_path);
        auto full = cloud_detail::join_windows_path(root_dir, rel_archive);
        if (!is_path_strictly_inside_root(root_dir, full)) return std::nullopt;
        return full;
    };

    if (action == LocalResolutionKind::keep_cloud_copy) {
        if (artifact_is_work_archive) {
            plan.diagnostic_code = "archive_already_in_work_dir";
            return plan;
        }
        if (!original_exists || !is_safe_workspace_data_rel_path(original_rel_from_root)) {
            plan.diagnostic_code = "missing_cloud_original";
            return plan;
        }
        auto archive_dst = make_archive_target(artifact_rel_from_root);
        if (!archive_dst) {
            plan.diagnostic_code = "unsafe_archive_destination";
            return plan;
        }
        plan.valid = true;
        plan.archive_source_path = artifact_full;
        plan.archive_target_path = *archive_dst;
        plan.diagnostic_code = "ok_keep_cloud_archive_conflict";
        return plan;
    }

    // LocalResolutionKind::keep_local_copy
    if (!is_safe_workspace_data_rel_path(original_rel_from_root)) {
        plan.diagnostic_code = "missing_or_unsafe_original_path";
        return plan;
    }
    const std::wstring original_full =
        cloud_detail::join_windows_path(root_dir, original_rel_from_root);
    if (!is_path_strictly_inside_root(root_dir, original_full)) {
        plan.diagnostic_code = "original_outside_root";
        return plan;
    }
    if (cloud_detail::ascii_iequals(artifact_full, original_full)) {
        plan.diagnostic_code = "source_equals_target";
        return plan;
    }
    if (original_exists) {
        auto archive_dst = make_archive_target(original_rel_from_root);
        if (!archive_dst) {
            plan.diagnostic_code = "unsafe_archive_destination";
            return plan;
        }
        plan.archive_source_path = original_full;
        plan.archive_target_path = *archive_dst;
    }
    plan.valid = true;
    plan.copy_primary_instead_of_move = artifact_is_work_archive;
    plan.primary_source_path = artifact_full;
    plan.primary_target_path = original_full;
    plan.diagnostic_code = artifact_is_work_archive ? "ok_restore_archive_to_original" : "ok_keep_local_promote_conflict";
    return plan;
}

// Builds safe Explorer `/select,"<path>"` arguments after verifying the path is
// strictly inside `root_dir` (or matches `root_dir\.cloudsync-work`).
[[nodiscard]] inline std::optional<std::wstring> build_explorer_select_args(
    std::wstring_view root_dir,
    std::wstring_view target_path) {
    if (!is_path_strictly_inside_root(root_dir, target_path)) {
        return std::nullopt;
    }
    std::wstring args = L"/select,";
    args += detail::quote_windows_arg(target_path);
    return args;
}

// Compile-time safety assertions on honest Mode 5 / Mode 6 provider copy.
static_assert(provider_deletion_off_notice(CloudProviderKind::onedrive).en.find(L"Deletion propagation is OFF") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::onedrive).en.find(L"OneDrive Recycle Bin") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::onedrive).zh.find(L"关闭删除传播") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::onedrive).zh.find(L"OneDrive 回收站") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::google_drive).en.find(L"Deletion propagation is OFF") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::google_drive).en.find(L"Google Drive Trash") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::google_drive).zh.find(L"关闭删除传播") != std::wstring_view::npos);
static_assert(provider_deletion_off_notice(CloudProviderKind::google_drive).zh.find(L"Google Drive 回收站") != std::wstring_view::npos);
static_assert(provider_online_recycle_url(CloudProviderKind::onedrive).starts_with(L"https://"));
static_assert(provider_online_recycle_url(CloudProviderKind::google_drive).starts_with(L"https://"));

[[nodiscard]] constexpr BilingualCopy inspect_outcome_summary(WpsInspectOutcome outcome) noexcept {
    switch (outcome) {
    case WpsInspectOutcome::not_inspected:
        return {
            L"Read-only inspection has not run yet. Original files and the index remain untouched.",
            L"尚未执行只读检查。原文件与本地索引均未改动。"
        };
    case WpsInspectOutcome::pending_settle_eligible:
        return {
            L"Read-only inspection verified one already-published pending replacement (epoch 6). Explicit settlement is now available with confirmation. Files and index have not been modified yet.",
            L"只读检查已核验 1 项可显式结算的已发布待处理项（阶段 published / epoch 6）。现在可点击「显式结算」并经二次确认后仅更新索引基线；当前文件与索引尚未修改。"
        };
    case WpsInspectOutcome::pending_retained_not_settleable:
        return {
            L"Read-only inspection found a retained pending replacement that does NOT meet published settlement preconditions. Explicit settlement stays disabled; keep all files and the index intact.",
            L"只读检查发现已保留的待处理项，但当前不满足已发布显式结算前提。显式结算保持禁用；请保留所有原文件、暂存文件与本地索引，切勿删除索引。"
        };
    case WpsInspectOutcome::no_pending_replacement:
        return {
            L"Read-only inspection reported no_pending_replacement in the stopped index. This does NOT mean global synchronization succeeded. Explicit settlement stays disabled; do not delete the index.",
            L"只读检查返回 no_pending_replacement（停止索引中无待结算替换记录）。注意：无待处理项不代表全局同步成功，显式结算保持禁用，请勿删除索引。"
        };
    case WpsInspectOutcome::unknown_or_parse_error:
        return {
            L"Inspection returned UNKNOWN or unverified output. This does NOT mean global synchronization succeeded. Explicit settlement stays disabled; no automatic retry or index deletion.",
            L"只读检查返回未知状态（UNKNOWN）或无法核验的输出。注意：未知状态绝不代表全局同步成功，显式结算保持禁用，不会自动重试或删除索引。"
        };
    case WpsInspectOutcome::process_failed:
        return {
            L"Read-only inspection could not complete (for example, workspace is still active, WAL/journal is present, or companion CLI exited with error). Do not delete the index; ensure the workspace is stopped and review diagnostics.",
            L"只读检查未能完成（可能工作区仍在运行、存在 WAL/journal 或配套 CLI 异常退出）。不会视为同步成功，也不会删除索引；请确认工作区已完全停止后查看诊断信息。"
        };
    }
    return {L"Unknown inspection state.", L"未知检查状态。"};
}

[[nodiscard]] constexpr BilingualCopy settle_outcome_summary(WpsSettleOutcome outcome) noexcept {
    switch (outcome) {
    case WpsSettleOutcome::not_attempted:
        return {L"", L""};
    case WpsSettleOutcome::settled_existing_publication:
        return {
            L"Explicit settlement succeeded for the reviewed already-published item (index baseline updated, pending cleared, workspace files untouched, no remote call). This settles only this item and does NOT equal global synchronization success.",
            L"已对核验通过的待处理项完成显式结算（已更新本地索引基线并清除该待处理记录，未修改工作区数据文件，未请求远端接口）。注意：这仅表示该条目已结算，不代表全局同步成功。"
        };
    case WpsSettleOutcome::failed_or_uncertain:
        return {
            L"Explicit settlement failed or its commit outcome is uncertain. Do NOT retry blindly and do NOT delete the index. Run read-only inspection again on the stopped workspace.",
            L"显式结算失败或提交结果不确定。请勿盲目自动重试，也不要删除索引；请保持工作区停止并重新执行只读检查核对现状。"
        };
    }
    return {L"", L""};
}

// Compile-time safety assertions on honest copy (mirrors wps_watch_diagnostic.h discipline).
static_assert(inspect_outcome_summary(WpsInspectOutcome::no_pending_replacement).en.find(L"does NOT mean global synchronization succeeded") != std::wstring_view::npos);
static_assert(inspect_outcome_summary(WpsInspectOutcome::no_pending_replacement).zh.find(L"不代表全局同步成功") != std::wstring_view::npos);
static_assert(inspect_outcome_summary(WpsInspectOutcome::unknown_or_parse_error).en.find(L"does NOT mean global synchronization succeeded") != std::wstring_view::npos);
static_assert(inspect_outcome_summary(WpsInspectOutcome::unknown_or_parse_error).zh.find(L"绝不代表全局同步成功") != std::wstring_view::npos);
static_assert(settle_outcome_summary(WpsSettleOutcome::settled_existing_publication).en.find(L"does NOT equal global synchronization success") != std::wstring_view::npos);
static_assert(settle_outcome_summary(WpsSettleOutcome::settled_existing_publication).zh.find(L"不代表全局同步成功") != std::wstring_view::npos);
static_assert(settle_outcome_summary(WpsSettleOutcome::failed_or_uncertain).en.find(L"Do NOT retry blindly") != std::wstring_view::npos);
static_assert(settle_outcome_summary(WpsSettleOutcome::failed_or_uncertain).zh.find(L"请勿盲目自动重试") != std::wstring_view::npos);

} // namespace conflict_pending_decision_route
