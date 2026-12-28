#pragma once
// Pure C++20 read-only view classifiers for R2-7 shared Desktop workspace
// options (Direct S3 explicit Pack/Split route status + Joint V3 / background
// status summaries). Zero Win32, WinRT, WinUI, filesystem, or registry deps.
//
// Invariants:
// - Never implies auto-enrollment of Direct S3 Pack/Split or auto-upgrade of
//   V1/V2 Explorer roots.
// - Non-zero raw_fallback_count or malformed schema always fails closed to
//   Unknown / Held rather than claiming ready or synced.

#include <cstdint>
#include <string>
#include <string_view>

namespace r2_7_workspace_options {

enum class DirectS3RouteState : std::uint8_t {
    Unknown,
    LegacyNotEnrolled,
    EnrolledReady,
    EnrolledHeld,
};

struct DirectS3RouteFacts {
    std::uint32_t schema = 0;
    bool enrolled = false;
    std::wstring_view admission;
    bool has_unresolved_hold = false;
    std::uint64_t committed_count = 0;
    std::uint64_t raw_fallback_count = 0;
};

[[nodiscard]] constexpr DirectS3RouteState classify_direct_s3_route(
    DirectS3RouteFacts const& f) noexcept {
    if (f.schema != 1 || f.raw_fallback_count != 0) {
        return DirectS3RouteState::Unknown;
    }
    if (!f.enrolled && f.admission == L"legacy_not_enrolled" && !f.has_unresolved_hold) {
        return DirectS3RouteState::LegacyNotEnrolled;
    }
    if (f.enrolled && f.admission == L"explicit_opt_in") {
        return f.has_unresolved_hold
            ? DirectS3RouteState::EnrolledHeld
            : DirectS3RouteState::EnrolledReady;
    }
    return DirectS3RouteState::Unknown;
}

[[nodiscard]] inline std::wstring direct_s3_route_message(
    DirectS3RouteState state,
    std::uint64_t committed_count,
    std::wstring_view hold_reason,
    bool zh) {
    switch (state) {
    case DirectS3RouteState::LegacyNotEnrolled:
        return zh
            ? L"Direct S3 自动 Pack/Split 路由未启用（保持旧版普通 Direct 同步行为，不自动迁移）。"
            : L"Direct S3 automatic Pack/Split routing is not enrolled (legacy Direct behavior preserved; no automatic migration).";
    case DirectS3RouteState::EnrolledReady:
        return zh
            ? (L"Direct S3 显式 Pack/Split 路由已启用（已提交对象：" + std::to_wstring(committed_count) + L"，0 Raw 回退）。")
            : (L"Direct S3 explicit Pack/Split routing is active (committed items: " + std::to_wstring(committed_count) + L", 0 Raw fallback).");
    case DirectS3RouteState::EnrolledHeld: {
        std::wstring base = zh
            ? L"Direct S3 显式 Pack/Split 路由处于 HOLD 保护状态（不回退 Raw，请先核查）："
            : L"Direct S3 explicit Pack/Split routing is HELD (no Raw fallback; inspect before continuing): ";
        if (!hold_reason.empty()) {
            base.append(hold_reason.substr(0, 160));
        } else {
            base.append(zh ? L"未解决的对账或条件约束。" : L"unresolved reconciliation or qualification hold.");
        }
        return base;
    }
    default:
        return zh
            ? L"无法确认 Direct S3 路由状态；保留现有工作区配置与本地文件，未作任何修改。"
            : L"Direct S3 route status could not be confirmed; existing workspace settings and local files are unchanged.";
    }
}

[[nodiscard]] constexpr bool direct_s3_route_requires_attention(
    DirectS3RouteState state) noexcept {
    return state == DirectS3RouteState::EnrolledHeld || state == DirectS3RouteState::Unknown;
}

} // namespace r2_7_workspace_options
