#include "r2_7_workspace_options_view.h"
#include "direct_s3_route_status_ui.h"
#include <cassert>
#include <cstdio>

int main() {
    using namespace r2_7_workspace_options;

    // 1. Legacy not enrolled (default ordinary Direct unchanged).
    constexpr DirectS3RouteFacts legacy{1, false, L"legacy_not_enrolled", false, 0, 0};
    static_assert(classify_direct_s3_route(legacy) == DirectS3RouteState::LegacyNotEnrolled);
    static_assert(!direct_s3_route_requires_attention(DirectS3RouteState::LegacyNotEnrolled));
    assert(!direct_s3_route_message(DirectS3RouteState::LegacyNotEnrolled, 0, L"", true).empty());
    assert(!direct_s3_route_message(DirectS3RouteState::LegacyNotEnrolled, 0, L"", false).empty());

    // 2. Explicit opt-in ready with 0 Raw fallback.
    constexpr DirectS3RouteFacts ready{1, true, L"explicit_opt_in", false, 4, 0};
    static_assert(classify_direct_s3_route(ready) == DirectS3RouteState::EnrolledReady);
    static_assert(!direct_s3_route_requires_attention(DirectS3RouteState::EnrolledReady));
    auto readyMsg = direct_s3_route_message(DirectS3RouteState::EnrolledReady, 4, L"", false);
    assert(readyMsg.find(L"4") != std::wstring::npos);

    // 3. Explicit opt-in with unresolved hold -> EnrolledHeld (requires attention).
    constexpr DirectS3RouteFacts held{1, true, L"explicit_opt_in", true, 2, 0};
    static_assert(classify_direct_s3_route(held) == DirectS3RouteState::EnrolledHeld);
    static_assert(direct_s3_route_requires_attention(DirectS3RouteState::EnrolledHeld));
    auto heldMsg = direct_s3_route_message(DirectS3RouteState::EnrolledHeld, 2, L"412_precondition_failed", false);
    assert(heldMsg.find(L"412_precondition_failed") != std::wstring::npos);

    // 4. Fail-closed invariants: wrong schema, raw_fallback_count > 0, or mismatched admission/enrolled.
    constexpr DirectS3RouteFacts badSchema{2, false, L"legacy_not_enrolled", false, 0, 0};
    constexpr DirectS3RouteFacts rawFallback{1, true, L"explicit_opt_in", false, 1, 1};
    constexpr DirectS3RouteFacts mismatch1{1, true, L"legacy_not_enrolled", false, 0, 0};
    constexpr DirectS3RouteFacts mismatch2{1, false, L"explicit_opt_in", false, 0, 0};
    constexpr DirectS3RouteFacts legacyWithHold{1, false, L"legacy_not_enrolled", true, 0, 0};
    static_assert(classify_direct_s3_route(badSchema) == DirectS3RouteState::Unknown);
    static_assert(classify_direct_s3_route(rawFallback) == DirectS3RouteState::Unknown);
    static_assert(classify_direct_s3_route(mismatch1) == DirectS3RouteState::Unknown);
    static_assert(classify_direct_s3_route(mismatch2) == DirectS3RouteState::Unknown);
    static_assert(classify_direct_s3_route(legacyWithHold) == DirectS3RouteState::Unknown);
    static_assert(direct_s3_route_requires_attention(DirectS3RouteState::Unknown));

    using direct_s3_route_status_ui::Scope;
    using direct_s3_route_status_ui::status_command;
    auto q=[](std::wstring const& v){return L"\""+v+L"\"";};
    Scope scope{L"sample",LR"(C:\Sync root)",LR"(D:\State folder)",LR"(D:\Storage\config.json)",L"1",L"cloudsync",L"epoch"};
    auto cmd=status_command(scope,q);
    assert(cmd&&*cmd==LR"(--desktop-profile "sample" --processor-family cloudsync direct-s3-route --root "C:\Sync root" --state "D:\State folder" --storage "D:\Storage\config.json" status --offline)");
    auto mismatched=scope;mismatched.epoch.clear();assert(!status_command(mismatched,q)&&mismatched!=scope);
    mismatched=scope;mismatched.root=L"relative";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.state.clear();assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.storage=L"not a path";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.storage=L"C:\\x\" enable";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.profile=L"other --enroll-processor-family";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.family=L"restic";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.mode=L"0";assert(!status_command(mismatched,q));
    mismatched=scope;mismatched.storage=LR"(D:\other.json)";assert(mismatched!=scope);
    std::puts("PASS: R2-7 workspace options view and scoped offline status command");
    return 0;
}
