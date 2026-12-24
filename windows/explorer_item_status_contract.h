#pragma once

// Pure presentation contract, not a Shell extension or status publisher.
// Only current, verified item-level application evidence may enter this mapping.
// No CFAPI, system status, transfer progress, registry, or filesystem operations.
#include <cstdint>
#include <string_view>

namespace cloudsync::explorer_item_status {

enum class provider_kind : std::uint8_t { unknown, cloud_files, local_file, winfsp, other };
enum class root_binding : std::uint8_t { unknown, different_provider, owned_and_registered };
enum class item_binding : std::uint8_t { unknown, outside_root, ordinary_path, verified_owned_item };
enum class evidence : std::uint8_t { unknown, absent, present };
enum class language : std::uint8_t { english, simplified_chinese };
enum class badge : std::uint8_t { sync_failure, conflict, excluded };

struct verified_scope {
    provider_kind provider = provider_kind::unknown;
    root_binding root = root_binding::unknown;
    item_binding item = item_binding::unknown;
};

struct app_facts {
    // A retry, offline state, or generic Shell failure is not a verified
    // terminal sync failure. Unknown or stale evidence is never "absent".
    evidence terminal_sync_failure = evidence::unknown;
    evidence unresolved_conflict = evidence::unknown;
    evidence active_user_exclusion = evidence::unknown;
};

enum class action : std::uint8_t {
    no_change,        // Cannot prove scope or evidence: no mutation.
    clear_own_badge,  // Remove only this provider's explicit extra property.
    show_own_badge   // Add or update only this provider's extra property.
};

struct decision {
    action operation;
    std::uint16_t icon_resource_id; // Positive resource ID, not Shell syntax.
    std::wstring_view text;         // Localized static value, never event content.
};

[[nodiscard]] constexpr decision resolve(
    verified_scope scope, app_facts facts, language ui) noexcept {
    if (scope.provider != provider_kind::cloud_files ||
        scope.root != root_binding::owned_and_registered ||
        scope.item != item_binding::verified_owned_item) {
        return {action::no_change, 0, {}};
    }

    const auto format = [ui](badge kind) constexpr -> decision {
        const bool zh = ui == language::simplified_chinese;
        switch (kind) {
        case badge::sync_failure:
            return {action::show_own_badge, 232, zh ? L"同步失败" : L"Sync failed"};
        case badge::conflict:
            return {action::show_own_badge, 233, zh ? L"同步冲突" : L"Sync conflict"};
        case badge::excluded:
            return {action::show_own_badge, 231, zh ? L"已排除同步" : L"Excluded from sync"};
        }
        return {action::no_change, 0, {}};
    };

    // Unknown/stale higher priority is not permission to show a lower badge.
    if (facts.terminal_sync_failure == evidence::present) return format(badge::sync_failure);
    if (facts.terminal_sync_failure != evidence::absent) return {action::no_change, 0, {}};
    if (facts.unresolved_conflict == evidence::present) return format(badge::conflict);
    if (facts.unresolved_conflict != evidence::absent) return {action::no_change, 0, {}};
    if (facts.active_user_exclusion == evidence::present) return format(badge::excluded);
    if (facts.active_user_exclusion != evidence::absent) return {action::no_change, 0, {}};
    return {action::clear_own_badge, 0, {}};
}

} // namespace cloudsync::explorer_item_status
