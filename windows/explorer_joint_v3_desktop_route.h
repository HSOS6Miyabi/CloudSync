#pragma once
// Pure constexpr C++20 route, lifecycle, and final-projection-vector classifier
// for CloudSync Joint V3 (7-definition) Explorer SyncRoot product entry.
// Zero COM, WinRT, WinUI, Win32, filesystem, or registry dependencies.
//
// Default-Plus Rule:
// - Internal UI omits Included (1, 202) from the default display vector while
//   keeping all 7 definitions (ID 1..7) registered and preserving ID1 semantics.
// - Excluded (1, 231) is preserved as sole entry; ID2 failed (2, 232) and
//   conflict (2, 233) remain unchanged.
// - This layer ONLY consumes the final projection vector (never removes (1,202)
//   itself and never assumes (1,202) is always present). Both with-(1,202) and
//   without-(1,202) vectors — including empty [] — are valid.
// - ID5 (5, 243) and ID7 (7, 245) are mutually exclusive on any single file,
//   disallowed on directories, and strictly require live authenticated marker2
//   (pack_members >= 2) / marker4 (data_parts >= 2) proofs.

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace explorer_joint_v3_desktop_route {

inline constexpr std::uint8_t definition_count = 7;

inline constexpr std::uint8_t prop_scope = 1;
inline constexpr std::uint8_t prop_sync_status = 2;
inline constexpr std::uint8_t prop_encryption = 3;
inline constexpr std::uint8_t prop_compression = 4;
inline constexpr std::uint8_t prop_packing = 5;
inline constexpr std::uint8_t prop_preview = 6;
inline constexpr std::uint8_t prop_splitting = 7;

inline constexpr std::uint16_t icon_included = 202;
inline constexpr std::uint16_t icon_excluded = 231;
inline constexpr std::uint16_t icon_sync_failed = 232;
inline constexpr std::uint16_t icon_sync_conflict = 233;
inline constexpr std::uint16_t icon_encryption = 241;
inline constexpr std::uint16_t icon_compression = 242;
inline constexpr std::uint16_t icon_packing = 243;
inline constexpr std::uint16_t icon_preview = 244;
inline constexpr std::uint16_t icon_splitting = 245;

enum class LifecyclePhase : std::uint8_t {
    unavailable,
    uninitialized,
    active,
    stopped_rearm_eligible,
    retired_rejoin_eligible,
    held_uncertain,
    held_wrong_root,
    held_stale_generation,
    held_v2_no_auto_upgrade,
};

[[nodiscard]] constexpr LifecyclePhase parse_lifecycle_phase(std::wstring_view raw) noexcept {
    if (raw == L"uninitialized") return LifecyclePhase::uninitialized;
    if (raw == L"active") return LifecyclePhase::active;
    if (raw == L"stopped_rearm_eligible") return LifecyclePhase::stopped_rearm_eligible;
    if (raw == L"retired_rejoin_eligible") return LifecyclePhase::retired_rejoin_eligible;
    if (raw == L"held_uncertain") return LifecyclePhase::held_uncertain;
    if (raw == L"held_wrong_root") return LifecyclePhase::held_wrong_root;
    if (raw == L"held_stale_generation") return LifecyclePhase::held_stale_generation;
    if (raw == L"held_v2_no_auto_upgrade") return LifecyclePhase::held_v2_no_auto_upgrade;
    return LifecyclePhase::unavailable;
}

[[nodiscard]] constexpr bool is_hold_phase(LifecyclePhase p) noexcept {
    switch (p) {
    case LifecyclePhase::uninitialized:
    case LifecyclePhase::active:
    case LifecyclePhase::stopped_rearm_eligible:
    case LifecyclePhase::retired_rejoin_eligible:
        return false;
    case LifecyclePhase::unavailable:
    case LifecyclePhase::held_uncertain:
    case LifecyclePhase::held_wrong_root:
    case LifecyclePhase::held_stale_generation:
    case LifecyclePhase::held_v2_no_auto_upgrade:
        return true;
    }
    return true;
}

struct OwnerFacts {
    bool exact_companion_pair = false;
    bool valid_state_and_root = false;
    bool credential_bound = false;
    bool live_v3_qualified = false;
    bool live_v2_or_legacy_detected = false;
    bool has_uncertain_items = false;
    bool has_stored_generation = false;
    bool has_owner_epoch = false;
    bool generation_matches_live = false;
    bool root_physical_matches_live = false;
};

struct RouteDecision {
    LifecyclePhase phase = LifecyclePhase::unavailable;
    bool is_hold = true;
    bool allow_create = false;
    bool allow_join = false;
    bool allow_stop = false;
    bool allow_rearm = false;
    bool allow_retire = false;
    bool allow_rejoin = false;
    bool auto_upgrade_v2_permitted = false;
    bool implicit_restart_permitted = false;
};

[[nodiscard]] constexpr RouteDecision make_hold(LifecyclePhase phase) noexcept {
    RouteDecision d{};
    d.phase = phase;
    d.is_hold = true;
    return d;
}

[[nodiscard]] constexpr RouteDecision classify(
    OwnerFacts const& f,
    std::wstring_view raw_phase) noexcept {
    if (!f.exact_companion_pair || !f.valid_state_and_root) {
        return make_hold(LifecyclePhase::unavailable);
    }

    const LifecyclePhase parsed = parse_lifecycle_phase(raw_phase);
    if (parsed == LifecyclePhase::unavailable) {
        return make_hold(LifecyclePhase::unavailable);
    }

    // Legacy / V2 roots must NEVER auto-upgrade under any reported phase.
    if (f.live_v2_or_legacy_detected || parsed == LifecyclePhase::held_v2_no_auto_upgrade) {
        return make_hold(LifecyclePhase::held_v2_no_auto_upgrade);
    }

    // Explicit HOLD phases always fail closed with zero mutating admissions.
    if (parsed == LifecyclePhase::held_wrong_root) {
        return make_hold(LifecyclePhase::held_wrong_root);
    }
    if (parsed == LifecyclePhase::held_stale_generation) {
        return make_hold(LifecyclePhase::held_stale_generation);
    }
    if (parsed == LifecyclePhase::held_uncertain || f.has_uncertain_items) {
        return make_hold(LifecyclePhase::held_uncertain);
    }

    RouteDecision d{};
    d.phase = parsed;
    d.is_hold = false;

    switch (parsed) {
    case LifecyclePhase::uninitialized:
        if (f.live_v3_qualified) {
            // Uninitialized state directory must not adopt an already live V3 root.
            return make_hold(LifecyclePhase::held_stale_generation);
        }
        d.allow_create = true;
        return d;

    case LifecyclePhase::active:
        if (!f.root_physical_matches_live) {
            return make_hold(LifecyclePhase::held_wrong_root);
        }
        if (!f.live_v3_qualified || !f.has_stored_generation || !f.has_owner_epoch ||
            !f.generation_matches_live) {
            return make_hold(LifecyclePhase::held_stale_generation);
        }
        d.allow_join = true;
        d.allow_stop = true;
        d.allow_retire = true;
        d.allow_rearm = f.credential_bound;
        return d;

    case LifecyclePhase::stopped_rearm_eligible:
        if (!f.root_physical_matches_live) {
            return make_hold(LifecyclePhase::held_wrong_root);
        }
        if (!f.live_v3_qualified || !f.generation_matches_live) {
            return make_hold(LifecyclePhase::held_stale_generation);
        }
        if (!f.credential_bound || !f.has_stored_generation || !f.has_owner_epoch) {
            return make_hold(LifecyclePhase::held_uncertain);
        }
        d.allow_rearm = true;
        d.allow_retire = true;
        return d;

    case LifecyclePhase::retired_rejoin_eligible:
        if (!f.root_physical_matches_live) {
            return make_hold(LifecyclePhase::held_wrong_root);
        }
        if (f.live_v3_qualified) {
            return make_hold(LifecyclePhase::held_stale_generation);
        }
        if (!f.credential_bound || !f.has_stored_generation || !f.has_owner_epoch) {
            return make_hold(LifecyclePhase::held_uncertain);
        }
        d.allow_rejoin = true;
        return d;

    default:
        return make_hold(LifecyclePhase::unavailable);
    }
}

[[nodiscard]] constexpr bool auto_upgrade_v2_permitted(LifecyclePhase) noexcept {
    return false;
}

[[nodiscard]] constexpr bool implicit_restart_permitted(LifecyclePhase) noexcept {
    return false;
}

[[nodiscard]] constexpr bool is_known_v3_tuple(
    std::uint8_t prop_id,
    std::uint16_t icon_id) noexcept {
    switch (prop_id) {
    case prop_scope:       return icon_id == icon_included || icon_id == icon_excluded;
    case prop_sync_status: return icon_id == icon_sync_failed || icon_id == icon_sync_conflict;
    case prop_encryption:  return icon_id == icon_encryption;
    case prop_compression: return icon_id == icon_compression;
    case prop_packing:     return icon_id == icon_packing;
    case prop_preview:     return icon_id == icon_preview;
    case prop_splitting:   return icon_id == icon_splitting;
    default:               return false;
    }
}

struct PropertyEntry {
    std::uint8_t prop_id = 0;
    std::uint16_t icon_id = 0;
};

struct LiveLayoutProof {
    bool has_marker2_pack_proof = false;
    std::uint32_t marker2_pack_members = 0;
    bool has_marker4_split_proof = false;
    std::uint32_t marker4_data_parts = 0;
};

[[nodiscard]] constexpr bool valid_live_pack_proof(LiveLayoutProof const& p) noexcept {
    return p.has_marker2_pack_proof && p.marker2_pack_members >= 2;
}

[[nodiscard]] constexpr bool valid_live_split_proof(LiveLayoutProof const& p) noexcept {
    return p.has_marker4_split_proof && p.marker4_data_parts >= 2;
}

enum class VectorRejection : std::uint8_t {
    ok,
    invalid_length_or_null,
    invalid_tuple,
    unsorted_or_duplicate,
    excluded_not_sole,
    directory_pack_or_split,
    pack_and_split_mutually_exclusive,
    id5_missing_live_proof,
    id7_missing_live_proof,
};

// Validates a final Joint V3 Explorer projection vector consumed by R2-2.
// Accepts BOTH default-plus-omitted vectors (including empty [] and vectors
// starting at ID2..ID7) AND explicit (1, 202) vectors, preserves Excluded
// (1, 231) as sole entry, keeps ID2 failed/conflict unchanged, and enforces
// ID5/ID7 mutual exclusion, file-only restriction, and live marker2/marker4
// proof requirements.
[[nodiscard]] constexpr VectorRejection validate_final_projection_vector(
    PropertyEntry const* entries,
    std::size_t count,
    bool is_directory,
    LiveLayoutProof const& proof) noexcept {
    if (count == 0) {
        return VectorRejection::ok;
    }
    if (!entries || count > definition_count) {
        return VectorRejection::invalid_length_or_null;
    }

    const bool first_is_excluded =
        entries[0].prop_id == prop_scope && entries[0].icon_id == icon_excluded;
    if (first_is_excluded && count > 1) {
        return VectorRejection::excluded_not_sole;
    }

    bool has_pack = false;
    bool has_split = false;
    std::uint8_t prev_id = 0;

    for (std::size_t i = 0; i < count; ++i) {
        const std::uint8_t pid = entries[i].prop_id;
        const std::uint16_t iid = entries[i].icon_id;
        if (pid < prop_scope || pid > prop_splitting || !is_known_v3_tuple(pid, iid)) {
            return VectorRejection::invalid_tuple;
        }
        if (pid <= prev_id) {
            return VectorRejection::unsorted_or_duplicate;
        }
        if (pid == prop_scope && iid == icon_excluded && i != 0) {
            return VectorRejection::excluded_not_sole;
        }
        prev_id = pid;

        if (pid == prop_packing) {
            if (is_directory) {
                return VectorRejection::directory_pack_or_split;
            }
            if (!valid_live_pack_proof(proof)) {
                return VectorRejection::id5_missing_live_proof;
            }
            has_pack = true;
        }
        if (pid == prop_splitting) {
            if (is_directory) {
                return VectorRejection::directory_pack_or_split;
            }
            if (!valid_live_split_proof(proof)) {
                return VectorRejection::id7_missing_live_proof;
            }
            has_split = true;
        }
    }

    if (has_pack && has_split) {
        return VectorRejection::pack_and_split_mutually_exclusive;
    }
    return VectorRejection::ok;
}

// Validates a caller-supplied base projection vector (before attaching any
// live marker2/marker4 layout proof). Strictly rejects caller-supplied ID5/ID7.
[[nodiscard]] constexpr VectorRejection validate_caller_base_vector(
    PropertyEntry const* entries,
    std::size_t count,
    bool is_directory) noexcept {
    return validate_final_projection_vector(entries, count, is_directory, LiveLayoutProof{});
}

[[nodiscard]] constexpr bool valid_proof_kind(std::wstring_view kind) noexcept {
    return kind == L"marker2-manual" ||
           kind == L"marker2-folder" ||
           kind == L"marker2-replaced" ||
           kind == L"marker4-streaming" ||
           kind == L"policy-unpacked";
}

[[nodiscard]] constexpr bool proof_kind_requires_managed_master(std::wstring_view kind) noexcept {
    return kind == L"marker2-manual" ||
           kind == L"marker2-folder" ||
           kind == L"marker2-replaced" ||
           kind == L"marker4-streaming";
}

[[nodiscard]] constexpr wchar_t const* phase_summary(LifecyclePhase phase, bool zh) noexcept {
    switch (phase) {
    case LifecyclePhase::uninitialized:
        return zh
            ? L"未初始化：可显式创建全新的 7 定义 Joint V3 同步根（不会自动升级 V1/V2 目录）。"
            : L"Uninitialized: eligible to explicitly register a fresh 7-definition Joint V3 sync root (never auto-upgrades V1/V2).";
    case LifecyclePhase::active:
        return zh
            ? L"运行就绪：已验证 7 定义 Joint V3 注册与物理根绑定，可显式接入工作区、停止或退场。"
            : L"Active: verified 7-definition Joint V3 registration and physical root binding; eligible for explicit join, stop, or retire.";
    case LifecyclePhase::stopped_rearm_eligible:
        return zh
            ? L"已停止（等待显式重武装）：保留现有注册与文件，禁止隐式重启；凭据和上轮纪元核验后可重武装或退场。"
            : L"Stopped (rearm eligible): registration and files preserved with no implicit restart; rearm or retire requires credential and prior epoch.";
    case LifecyclePhase::retired_rejoin_eligible:
        return zh
            ? L"已干净退场（可显式重新加入）：四重缺失已核验且本地文件保留；可在新代际下显式重新加入。"
            : L"Retired (rejoin eligible): 4-way absence verified with local files preserved; eligible for explicit rejoin under a fresh generation.";
    case LifecyclePhase::held_uncertain:
        return zh
            ? L"挂起（状态未决 HOLD）：检测到未确认项目或状态不一致，已禁止变更操作；请保留证据并检查状态。"
            : L"HOLD (uncertain state): unacknowledged item or inconsistent state detected; mutations blocked — preserve evidence and inspect status.";
    case LifecyclePhase::held_wrong_root:
        return zh
            ? L"挂起（根目录不匹配 HOLD）：当前目录物理标识与已绑定根不一致，已拒绝所有变更。"
            : L"HOLD (wrong root): target directory physical FileID does not match the bound sync root; all mutations refused.";
    case LifecyclePhase::held_stale_generation:
        return zh
            ? L"挂起（代际陈旧或注册偏移 HOLD）：系统实时注册代际与持久化记录不一致，禁止继续操作。"
            : L"HOLD (stale generation): live OS registration generation does not match durable owner state; mutations blocked.";
    case LifecyclePhase::held_v2_no_auto_upgrade:
        return zh
            ? L"挂起（检测到 V1/V2 根 HOLD）：严禁自动升级旧版同步根，请保留原目录与文件。"
            : L"HOLD (existing V1/V2 root detected): automatic upgrade to Joint V3 is strictly prohibited; preserve existing folder and files.";
    case LifecyclePhase::unavailable:
        return zh
            ? L"不可用：未能通过配套 CLI 核验 Joint V3 状态，当前不允许执行任何注册或生命周期变更。"
            : L"Unavailable: could not verify Joint V3 status via paired CLI; no registration or lifecycle mutations permitted.";
    }
    return zh ? L"不可用" : L"Unavailable";
}

} // namespace explorer_joint_v3_desktop_route
