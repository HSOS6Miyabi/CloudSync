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

[[nodiscard]] inline std::wstring localize_direct_s3_hold_reason(
    std::wstring_view hold_reason,
    bool zh) {
    if (hold_reason.empty()) {
        return zh ? L"存在未解决的对账或兼容条件约束。" : L"unresolved reconciliation or qualification hold.";
    }
    if (hold_reason == L"412_precondition_failed") {
        return zh
            ? L"远端前置条件校验未通过（412_precondition_failed）。"
            : L"remote precondition check failed (412_precondition_failed).";
    }
    if (hold_reason == L"etag_mismatch") {
        return zh
            ? L"远端对象校验标记不一致（etag_mismatch）。"
            : L"remote ETag mismatch (etag_mismatch).";
    }
    if (hold_reason == L"manifest_conflict") {
        return zh
            ? L"清单版本冲突（manifest_conflict）。"
            : L"manifest version conflict (manifest_conflict).";
    }
    if (hold_reason == L"incomplete_multipart") {
        return zh
            ? L"分片上传尚未完成（incomplete_multipart）。"
            : L"incomplete multipart upload (incomplete_multipart).";
    }
    if (hold_reason == L"raw_fallback_detected") {
        return zh
            ? L"检测到未授权的直传回退（raw_fallback_detected）。"
            : L"unauthorized raw fallback detected (raw_fallback_detected).";
    }
    if (hold_reason == L"qualification_failed") {
        return zh
            ? L"远端兼容资质核验未通过（qualification_failed）。"
            : L"remote qualification check failed (qualification_failed).";
    }
    return std::wstring(hold_reason.substr(0, 160));
}

[[nodiscard]] inline std::wstring direct_s3_route_message(
    DirectS3RouteState state,
    std::uint64_t committed_count,
    std::wstring_view hold_reason,
    bool zh) {
    switch (state) {
    case DirectS3RouteState::LegacyNotEnrolled:
        return zh
            ? L"S3 直连自动打包/分片路由未启用（继续保持旧版普通直连同步行为，不会自动迁移）。"
            : L"Direct S3 automatic Pack/Split routing is not enrolled (legacy Direct behavior preserved; no automatic migration).";
    case DirectS3RouteState::EnrolledReady:
        return zh
            ? (L"S3 直连显式打包/分片路由已启用（已提交对象：" + std::to_wstring(committed_count) + L"，0 次直传回退）。")
            : (L"Direct S3 explicit Pack/Split routing is active (committed items: " + std::to_wstring(committed_count) + L", 0 raw fallback).");
    case DirectS3RouteState::EnrolledHeld: {
        std::wstring base = zh
            ? L"S3 直连显式打包/分片路由处于 HOLD 保护状态（不回退直传，请先核查）："
            : L"Direct S3 explicit Pack/Split routing is HELD (no raw fallback; inspect before continuing): ";
        base.append(localize_direct_s3_hold_reason(hold_reason, zh));
        return base;
    }
    default:
        return zh
            ? L"无法确认 S3 直连路由状态；保留现有工作区配置与本地文件，未作任何修改。"
            : L"Direct S3 route status could not be confirmed; existing workspace settings and local files are unchanged.";
    }
}

[[nodiscard]] constexpr bool direct_s3_route_requires_attention(
    DirectS3RouteState state) noexcept {
    return state == DirectS3RouteState::EnrolledHeld || state == DirectS3RouteState::Unknown;
}

} // namespace r2_7_workspace_options
