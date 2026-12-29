#include <cassert>
#include <cmath>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>

// Pure presentation host stubs matching tests/ui_language_wps_existing_editor.cpp
using hstring = std::wstring;
inline unsigned short GetUserDefaultUILanguage() { return 0x0409; }
#ifndef PRIMARYLANGID
#define PRIMARYLANGID(id) ((id) & 0x3ff)
#endif
#ifndef LANG_CHINESE
#define LANG_CHINESE 0x04
#endif

#include "folder_path_input.h"
#include "managed_workspace_picker_panel_layout_spec.h"
#include "provider_recycle_capability_view_r2.h"
#include "r2_7_workspace_options_view.h"
#include "settings_window_layout.h"
#include "ui_language.h"
#include "wizard_close_gate.h"
#include "wizard_footer_layout.h"
#include "wps_login_footer_layout.h"

namespace {

void test_settings_and_footer_layout() {
    using namespace settings_window_layout;
    assert(minimum_width_dip(940) == 700);
    assert(minimum_width_dip(520) == 520);
    assert(minimum_height_dip(740) == 480);
    assert(minimum_height_dip(420) == 420);

    // Compact and spacious WPS dialog caps stay bounded across DPIs.
    assert(wps_dialog_max_width(400.0) == 380.0);
    assert(wps_dialog_max_width(940.0) == 820.0);
    assert(wps_setup_scroll_max_height(420.0) == 170.0);
    assert(wps_setup_scroll_max_height(900.0) == 500.0);

    // WPS login footer responsive stacking breakpoint.
    assert(wps_login_footer_stacked(439.5));
    assert(!wps_login_footer_stacked(440.0));
    assert(wps_login_footer_stacked(std::numeric_limits<double>::quiet_NaN()));

    // Wizard footer width decision handles narrow & invalid widths safely.
    using namespace wizard_footer_layout;
    assert(stack_review_row(359.0));
    assert(!stack_review_row(360.0));
    assert(stack_review_row(std::numeric_limits<double>::quiet_NaN()));
    assert((choose(600.0, 220.0, 240.0) == arrangement{false, false, false}));
    assert((choose(420.0, 220.0, 240.0) == arrangement{true, false, false}));
    assert((choose(200.0, 220.0, 160.0) == arrangement{true, true, false}));
    assert((choose(0.0, 100.0, 100.0) == arrangement{true, true, true}));
}

void test_dpi_vs_text_scale_panel_layout() {
    using namespace managed_workspace_picker::panel::layout;

    // A 900x700 DIP viewport with 1.0 text scale (regardless of 150%/200% monitor DPI)
    // must NOT be falsely forced into wholeScroll/rowActionBelow mode.
    auto normal = layout_spec(900.0, 700.0, 1.0);
    assert(!normal.wholeScroll);
    assert(!normal.rowActionBelow);
    assert(normal.footerColumns == 3);
    assert(normal.horizontalPadding == 20.0);

    // Accessibility TextScaleFactor >= 1.5 MUST engage wholeScroll for legibility.
    auto largeText = layout_spec(900.0, 700.0, 1.5);
    assert(largeText.wholeScroll);
    assert(largeText.footerColumns == 3);

    // Narrow 480 DIP viewport stacks row actions below and uses compact padding.
    auto narrow = layout_spec(480.0, 620.0, 1.0);
    assert(narrow.wholeScroll);
    assert(narrow.rowActionBelow);
    assert(narrow.footerColumns == 2);
    assert(narrow.horizontalPadding == 12.0);

    // Invalid / out-of-range measurements fail closed to conservative single-column layout.
    auto bad = layout_spec(900.0, 700.0, 0.5);
    assert(bad.wholeScroll && bad.rowActionBelow && bad.footerColumns == 1);
    auto nanSpec = layout_spec(std::numeric_limits<double>::quiet_NaN(), 700.0, 1.0);
    assert(nanSpec.wholeScroll && nanSpec.rowActionBelow && nanSpec.footerColumns == 1);
}

void test_wizard_close_gate() {
    using namespace wizard_close_gate;
    assert(skip_allowed(true, false, false, false));
    assert(!skip_allowed(true, true, false, false));
    assert(!skip_allowed(true, false, true, false));
    assert(!skip_allowed(true, false, false, true));

    assert(cancel_action(true, false, false, false, false, false) == CancelAction::Close);
    assert(cancel_action(true, true, false, false, false, true) == CancelAction::Refuse);
    assert(cancel_action(true, false, true, false, false, true) == CancelAction::StopConnection);
    assert(cancel_action(true, false, true, false, true, true) == CancelAction::Refuse);
    assert(cancel_action(true, false, true, false, false, false) == CancelAction::Refuse);
    assert(cancel_action(true, false, false, true, false, true) == CancelAction::Refuse);

    assert(confirmed_cancel_stop(true, true, true, true, true, true));
    assert(!confirmed_cancel_stop(true, true, true, true, true, false));
}

void test_recycle_capability_idiomatic_copy() {
    using namespace provider_recycle;
    ActiveEvidence empty{};
    Scope nativeScope{Mode::native, Storage::s3};
    auto nativeRemote = direction_copy(nativeScope, Direction::remote, empty);
    assert(nativeRemote.zh.find(L"Native") == std::wstring_view::npos);
    assert(nativeRemote.zh.find(L"尚未资格化") == std::wstring_view::npos);
    assert(nativeRemote.zh.find(L"原生模式") != std::wstring_view::npos);

    Scope directScope{Mode::direct, Storage::s3};
    auto directRemote = direction_copy(directScope, Direction::remote, empty);
    assert(directRemote.zh.find(L"CS ") == std::wstring_view::npos);
    assert(directRemote.zh.find(L"CloudSync") != std::wstring_view::npos);

    auto unknownRemote = direction_copy(Scope{Mode::unknown, Storage::unknown}, Direction::remote, empty);
    assert(unknownRemote.zh.find(L"CS ") == std::wstring_view::npos);
    assert(unknownRemote.zh.find(L"CloudSync") != std::wstring_view::npos);

    // Unqualified evidence never enables default recycle on both sides.
    assert(!default_both_recycle_for_new(directScope, empty, true));
}

void test_r2_7_direct_s3_route_view() {
    using namespace r2_7_workspace_options;
    constexpr DirectS3RouteFacts legacy{1, false, L"legacy_not_enrolled", false, 0, 0};
    assert(classify_direct_s3_route(legacy) == DirectS3RouteState::LegacyNotEnrolled);
    assert(!direct_s3_route_requires_attention(DirectS3RouteState::LegacyNotEnrolled));

    constexpr DirectS3RouteFacts held{1, true, L"explicit_opt_in", true, 3, 0};
    assert(classify_direct_s3_route(held) == DirectS3RouteState::EnrolledHeld);
    assert(direct_s3_route_requires_attention(DirectS3RouteState::EnrolledHeld));
    auto zhHeld = direct_s3_route_message(DirectS3RouteState::EnrolledHeld, 3, L"412_precondition_failed", true);
    assert(zhHeld.find(L"HOLD") != std::wstring::npos);
    assert(zhHeld.find(L"412_precondition_failed") != std::wstring::npos);

    // Non-zero raw fallback always fails closed to Unknown (requires attention).
    constexpr DirectS3RouteFacts rawFallback{1, true, L"explicit_opt_in", false, 3, 1};
    assert(classify_direct_s3_route(rawFallback) == DirectS3RouteState::Unknown);
    assert(direct_s3_route_requires_attention(DirectS3RouteState::Unknown));
}

void test_ui_language_coverage_and_no_chinglish() {
    ui::set_language(L"zh-CN");
    const wchar_t* requiredChineseKeys[] = {
        // Previously missing WPS legacy deletion phrases that caused mixed Chinglish
        L"The saved deletion directions are different and will be kept unchanged unless you change the deletion setting.",
        L"WPS deletion settings are not supported by this version. The saved settings have not been changed.",
        L"WPS deletion settings changed since they were opened. Reopen the configuration and review it before continuing.",
        // Newly surfaced UX / Fluent hierarchy labels
        L"Documents",
        L"No storage configuration selected yet",
        L"Diagnostics and compatibility",
        L"Manual browser Cookie sign-in (advanced)",
        L"Advanced options",
        L"Danger zone",
        L"Opening folder picker…",
        L"Refresh policy",
        L"View Recycle Bin & recovery details",
        L"Recycle Bin & recovery details",
        L"Advanced: Index directory",
        L"Use an existing configuration file",
        L"Open",
        L"Unmount",
        L"Cannot clear verified removal hold",
        L"Cannot confirm workspace retirement status",
        L"Configure direct storage in Workspaces before mounting a drive.",
        L"Set up WPS 365 in Workspaces before mounting a drive.",
        L"Choose an existing CloudSync folder in Workspaces before mounting a drive.",
        L"Reopening the app will not reconnect automatically.",
        L"Unexpected error.",
        L"Connection canceled before the first sync completed. Choose Connect & start syncing to try again when ready.",
        L"Connection canceled before the first sync completed. Choose Restore & connect to try again when ready.",
        L"not a WPS configuration",
        L"Unsupported WPS deletion policy",
        L"WPS candidate requires a child-only credential reference",
        L"Missing profile admission guard",
    };

    for (auto const* key : requiredChineseKeys) {
        std::wstring en(key);
        auto zh = ui::tr(en);
        assert(!zh.empty());
        assert(zh != en); // Must actually translate in Chinese mode!
    }

    // English mode must pass through verbatim.
    ui::set_language(L"en-US");
    for (auto const* key : requiredChineseKeys) {
        std::wstring en(key);
        assert(ui::tr(en) == en);
    }
}

void test_folder_path_input() {
    using namespace folder_path_input;
    assert(unwrap_explorer_copy(L"\"C:\\Users\\Alice\\Docs\"") == L"C:\\Users\\Alice\\Docs");
    assert(unwrap_explorer_copy(L"\"C:/Users/Alice/Docs\"") == L"\"C:/Users/Alice/Docs\"");
    assert(unwrap_explorer_copy(L"\"\\\\?\\C:\\Users\\Alice\"") == L"\"\\\\?\\C:\\Users\\Alice\"");
    assert(wizard_folder_value(L"  \"D:\\Sync\\Work\"  ") == L"D:\\Sync\\Work");
    auto norm = normalize_single_folder_edit(L"C:\\Sync\\Work\r\n");
    assert(norm.has_value() && *norm == L"C:\\Sync\\Work");
    assert(!normalize_single_folder_edit(L"C:\\A\nC:\\B").has_value());
}

} // namespace

int main() {
    test_settings_and_footer_layout();
    test_dpi_vs_text_scale_panel_layout();
    test_wizard_close_gate();
    test_recycle_capability_idiomatic_copy();
    test_r2_7_direct_s3_route_view();
    test_ui_language_coverage_and_no_chinglish();
    test_folder_path_input();
    std::puts("PASS: audit_ui_ux_defects_test (all UI/UX layout, DPI, close-gate, localization, and copy contracts verified)");
    return 0;
}
