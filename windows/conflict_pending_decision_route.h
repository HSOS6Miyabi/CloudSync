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

inline constexpr std::uint64_t default_wps_max_bytes = 1073741824ull; // 1 GiB
inline constexpr std::uint64_t max_wps_read_budget_bytes = (1ull << 40);
inline constexpr std::size_t max_cli_json_bytes = 1024u * 1024u; // 1 MiB

enum class SituationKind : std::uint8_t {
    none = 0,
    ordinary_conflict,
    wps_reconcile_pending,
    wps_sign_in_required,
    direct_s3_hold,
    direct_webdav_move_hold,
    direct_sftp_identity_hold,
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
        return false;
    }
    return true;
}

[[nodiscard]] constexpr DecisionRoute classify(WorkspaceFacts const& f) noexcept {
    DecisionRoute d{};
    d.requires_settle_confirmation = true;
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

    // 3. Ordinary sync conflict (state_conflict).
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

    // 4. WPS Sign-In renewal attention (distinct from reconcile; never exposes settle).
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
    std::wstring out;
    out.reserve(raw.size() + 2);
    out.push_back(L'"');
    out.append(raw);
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
    case SituationKind::none:
        return {{L"", L""}, {L"", L""}};
    }
    return {{L"", L""}, {L"", L""}};
}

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
