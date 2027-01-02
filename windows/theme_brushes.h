#pragma once
// Shared ElementTheme-aware WinUI 3 ThemeResource brush lookup and Fluent 2
// Dark/Light fallback tokens.
//
// Invariant:
//   When resolving a brush for ElementTheme::Dark or ElementTheme::Light, NEVER
//   fall back to bare ResourceDictionary::TryLookup(resKey) outside a matched
//   ThemeDictionaries[L"Dark" | L"Light" | L"Default"] entry. In WinUI 3,
//   bare TryLookup on Application::Current().Resources() can resolve the
//   app/Light brush inside an explicitly Dark subtree. Try the requested
//   theme across the dictionary tree first, then the matched Default entry.
//   WinUI 1.8 generic.xaml defines its native Dark palette under Default,
//   not Dark; skipping it would incorrectly discard real native resources.
//   Only when neither matched theme dictionary provides the key, use the
//   actual system accent palette or native Fluent token fallback below.

#ifndef WINRT_Microsoft_UI_Xaml_H
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <winrt/Microsoft.UI.Xaml.h>
#endif
#ifndef WINRT_Microsoft_UI_Xaml_Controls_H
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#endif
#ifndef WINRT_Microsoft_UI_Xaml_Media_H
#include <winrt/Microsoft.UI.Xaml.Media.h>
#endif
#ifndef WINRT_Windows_Foundation_Collections_H
#include <winrt/Windows.Foundation.Collections.h>
#endif
#ifndef WINRT_Windows_UI_H
#include <winrt/Windows.UI.h>
#endif
#ifndef WINRT_Windows_UI_ViewManagement_H
#include <winrt/Windows.UI.ViewManagement.h>
#endif

namespace theme_brushes {

inline winrt::Microsoft::UI::Xaml::Media::SolidColorBrush rgba_brush(
    uint8_t r, uint8_t g, uint8_t b, uint8_t a = 255) {
    return winrt::Microsoft::UI::Xaml::Media::SolidColorBrush(
        winrt::Windows::UI::Color{a, r, g, b});
}

inline winrt::Microsoft::UI::Xaml::ElementTheme resolve_effective_theme(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) noexcept {
    using winrt::Microsoft::UI::Xaml::Application;
    using winrt::Microsoft::UI::Xaml::ApplicationTheme;
    using winrt::Microsoft::UI::Xaml::ElementTheme;
    if (theme == ElementTheme::Dark || theme == ElementTheme::Light) return theme;
    try {
        if (auto app = Application::Current()) {
            return app.RequestedTheme() == ApplicationTheme::Dark
                ? ElementTheme::Dark
                : ElementTheme::Light;
        }
    } catch (...) {}
    return ElementTheme::Light;
}

inline winrt::Microsoft::UI::Xaml::ElementTheme element_theme_or_default(
    winrt::Microsoft::UI::Xaml::FrameworkElement const& element) noexcept {
    using winrt::Microsoft::UI::Xaml::ElementTheme;
    if (!element) return resolve_effective_theme(ElementTheme::Default);
    try {
        return resolve_effective_theme(element.ActualTheme());
    } catch (...) {}
    return resolve_effective_theme(ElementTheme::Default);
}

struct TokenPair {
    std::wstring_view key;
    winrt::Windows::UI::Color dark;
    winrt::Windows::UI::Color light;
};

// Official Windows 11 Fluent 2 Dark/Light RGBA tokens (winrt::Windows::UI::Color is {A, R, G, B}).
inline constexpr TokenPair kFluent2Tokens[] = {
    {L"CardBackgroundFillColorDefaultBrush",     {0x0D, 0xFF, 0xFF, 0xFF}, {0xB3, 0xFF, 0xFF, 0xFF}},
    {L"CardBackgroundFillColorSecondaryBrush",   {0x08, 0xFF, 0xFF, 0xFF}, {0x80, 0xF6, 0xF6, 0xF6}},
    {L"CardStrokeColorDefaultBrush",             {0x19, 0x00, 0x00, 0x00}, {0x0F, 0x00, 0x00, 0x00}},
    {L"ControlFillColorDefaultBrush",            {0x0F, 0xFF, 0xFF, 0xFF}, {0xB3, 0xFF, 0xFF, 0xFF}},
    {L"ControlAltFillColorSecondaryBrush",       {0x19, 0x00, 0x00, 0x00}, {0x06, 0x00, 0x00, 0x00}},
    {L"SubtleFillColorSecondaryBrush",           {0x0F, 0xFF, 0xFF, 0xFF}, {0x09, 0x00, 0x00, 0x00}},
    {L"DividerStrokeColorDefaultBrush",          {0x15, 0xFF, 0xFF, 0xFF}, {0x0F, 0x00, 0x00, 0x00}},
    {L"SolidBackgroundFillColorBaseBrush",       {0xFF, 0x20, 0x20, 0x20}, {0xFF, 0xF3, 0xF3, 0xF3}},
    {L"LayerFillColorDefaultBrush",              {0x4C, 0x3A, 0x3A, 0x3A}, {0x80, 0xFF, 0xFF, 0xFF}},
    {L"TextFillColorPrimaryBrush",               {0xFF, 0xFF, 0xFF, 0xFF}, {0xE4, 0x00, 0x00, 0x00}},
    {L"TextFillColorSecondaryBrush",             {0xC5, 0xFF, 0xFF, 0xFF}, {0x9E, 0x00, 0x00, 0x00}},
    {L"TextFillColorTertiaryBrush",              {0x87, 0xFF, 0xFF, 0xFF}, {0x72, 0x00, 0x00, 0x00}},
    {L"TextFillColorDisabledBrush",              {0x5D, 0xFF, 0xFF, 0xFF}, {0x5C, 0x00, 0x00, 0x00}},
    {L"AccentTextFillColorPrimaryBrush",         {0xFF, 0x99, 0xEB, 0xFF}, {0xFF, 0x00, 0x3E, 0x92}},
    {L"AccentFillColorDefaultBrush",             {0xFF, 0x60, 0xCD, 0xFF}, {0xFF, 0x00, 0x5F, 0xB8}},
    {L"TextOnAccentFillColorPrimaryBrush",       {0xFF, 0x00, 0x00, 0x00}, {0xFF, 0xFF, 0xFF, 0xFF}},
    {L"SystemFillColorSuccessBrush",             {0xFF, 0x6C, 0xCB, 0x5F}, {0xFF, 0x0F, 0x7B, 0x0F}},
    {L"SystemFillColorSuccessBackgroundBrush",   {0xFF, 0x39, 0x3D, 0x1B}, {0xFF, 0xDF, 0xF6, 0xDD}},
    {L"SystemFillColorCautionBrush",             {0xFF, 0xFC, 0xE1, 0x00}, {0xFF, 0x9D, 0x5D, 0x00}},
    {L"SystemFillColorCautionBackgroundBrush",   {0xFF, 0x43, 0x35, 0x19}, {0xFF, 0xFF, 0xF4, 0xCE}},
    {L"SystemFillColorCriticalBrush",            {0xFF, 0xFF, 0x99, 0xA4}, {0xFF, 0xC4, 0x2B, 0x1C}},
    {L"SystemFillColorCriticalBackgroundBrush",  {0xFF, 0x44, 0x27, 0x26}, {0xFF, 0xFD, 0xE7, 0xE9}},
};

inline TokenPair const* known_fluent2_token(std::wstring_view resourceKey) noexcept {
    for (auto const& token : kFluent2Tokens) {
        if (token.key == resourceKey) return &token;
    }
    return nullptr;
}
inline winrt::Windows::UI::Color fluent2_fallback_color(
    std::wstring_view resourceKey,
    winrt::Microsoft::UI::Xaml::ElementTheme effective) noexcept {
    bool const dark = (effective == winrt::Microsoft::UI::Xaml::ElementTheme::Dark);
    if (auto token = known_fluent2_token(resourceKey)) return dark ? token->dark : token->light;
    return dark ? winrt::Windows::UI::Color{0xFF, 0xFF, 0xFF, 0xFF}
                : winrt::Windows::UI::Color{0xE4, 0x00, 0x00, 0x00};
}

namespace detail {

inline winrt::Microsoft::UI::Xaml::Media::Brush lookup_in_matched_theme_dict(
    winrt::Microsoft::UI::Xaml::ResourceDictionary const& themeDict,
    winrt::Windows::Foundation::IInspectable const& resKey,
    int depth = 0) noexcept {
    using winrt::Microsoft::UI::Xaml::Media::Brush;
    using winrt::Microsoft::UI::Xaml::Media::SolidColorBrush;
    if (!themeDict || depth > 8) return nullptr;
    try {
        if (auto found = themeDict.TryLookup(resKey)) {
            if (auto b = found.try_as<Brush>()) return b;
            if (auto c = found.try_as<winrt::Windows::UI::Color>()) return SolidColorBrush(*c);
        }
        if (auto merged = themeDict.MergedDictionaries()) {
            for (auto i = merged.Size(); i > 0; --i) {
                if (auto b = lookup_in_matched_theme_dict(merged.GetAt(i - 1), resKey, depth + 1)) return b;
            }
        }
    } catch (...) {}
    return nullptr;
}

inline winrt::Microsoft::UI::Xaml::Media::Brush lookup_in_dictionary_tree(
    winrt::Microsoft::UI::Xaml::ResourceDictionary const& dict,
    winrt::Windows::Foundation::IInspectable const& themeKey,
    winrt::Windows::Foundation::IInspectable const& resKey,
    int depth = 0) noexcept {
    using winrt::Microsoft::UI::Xaml::ResourceDictionary;
    using winrt::Microsoft::UI::Xaml::Media::Brush;
    if (!dict || depth > 8) return nullptr;
    try {
        if (auto td = dict.ThemeDictionaries()) {
            if (auto foundTheme = td.TryLookup(themeKey)) {
                if (auto themeDict = foundTheme.try_as<ResourceDictionary>()) {
                    if (auto b = lookup_in_matched_theme_dict(themeDict, resKey, depth + 1)) {
                        return b;
                    }
                }
            }
        }
        if (auto merged = dict.MergedDictionaries()) {
            for (auto i = merged.Size(); i > 0; --i) {
                if (auto b = lookup_in_dictionary_tree(merged.GetAt(i - 1), themeKey, resKey, depth + 1)) {
                    return b;
                }
            }
        }
    } catch (...) {}
    return nullptr;
}

} // namespace detail

inline winrt::Microsoft::UI::Xaml::Media::Brush lookup_brush(
    wchar_t const* resourceKey,
    winrt::Microsoft::UI::Xaml::ElementTheme theme,
    winrt::Windows::UI::Color darkFallback,
    winrt::Windows::UI::Color lightFallback) {
    using winrt::Microsoft::UI::Xaml::Application;
    using winrt::Microsoft::UI::Xaml::ElementTheme;
    using winrt::Microsoft::UI::Xaml::Media::SolidColorBrush;
    auto const effective = resolve_effective_theme(theme);
    if (resourceKey && *resourceKey) {
        try {
            if (auto app = Application::Current()) {
                if (auto resources = app.Resources()) {
                    auto themeKey = winrt::box_value(winrt::hstring(
                        effective == ElementTheme::Dark ? L"Dark" : L"Light"));
                    auto resKey = winrt::box_value(winrt::hstring(resourceKey));
                    if (auto b = detail::lookup_in_dictionary_tree(resources, themeKey, resKey)) {
                        return b;
                    }
                    // Native WinUI generic.xaml uses Default for its Dark
                    // dictionary; Default is also the genuine ThemeResource
                    // fallback when a requested theme lacks an override.
                    auto nativeDefault = winrt::box_value(winrt::hstring(L"Default"));
                    if (auto b = detail::lookup_in_dictionary_tree(resources, nativeDefault, resKey)) {
                        return b;
                    }
                }
            }
        } catch (...) {}
        auto const key = std::wstring_view(resourceKey);
        bool const dark = effective == ElementTheme::Dark;
        // The native WinUI accent resources reference the system's actual
        // accent shades. A fixed blue fallback is wrong for custom accents.
        // These mappings are the same as WinUI 1.8 generic.xaml.
        if (key == L"AccentTextFillColorPrimaryBrush" || key == L"AccentFillColorDefaultBrush") {
            try {
                using winrt::Windows::UI::ViewManagement::UISettings;
                using winrt::Windows::UI::ViewManagement::UIColorType;
                auto const shade = key == L"AccentTextFillColorPrimaryBrush"
                    ? (dark ? UIColorType::AccentLight3 : UIColorType::AccentDark2)
                    : (dark ? UIColorType::AccentLight2 : UIColorType::AccentDark1);
                return SolidColorBrush(UISettings().GetColorValue(shade));
            } catch (...) {}
        }
        // Known semantic tokens have one shared native fallback, not the
        // caller's approximate copy. Preserve caller fallbacks for custom keys.
        if (auto token = known_fluent2_token(key)) {
            return SolidColorBrush(dark ? token->dark : token->light);
        }
    }
    return SolidColorBrush(effective == ElementTheme::Dark ? darkFallback : lightFallback);
}

inline winrt::Microsoft::UI::Xaml::Media::Brush lookup_brush(
    wchar_t const* resourceKey,
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    auto const effective = resolve_effective_theme(theme);
    std::wstring_view keyView = resourceKey ? std::wstring_view(resourceKey) : std::wstring_view{};
    return lookup_brush(
        resourceKey,
        effective,
        fluent2_fallback_color(keyView, winrt::Microsoft::UI::Xaml::ElementTheme::Dark),
        fluent2_fallback_color(keyView, winrt::Microsoft::UI::Xaml::ElementTheme::Light));
}

// Semantic Fluent 2 brush accessors
inline winrt::Microsoft::UI::Xaml::Media::Brush card_background_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"CardBackgroundFillColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush card_secondary_background_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"CardBackgroundFillColorSecondaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush card_stroke_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"CardStrokeColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush control_fill_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"ControlFillColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush control_alt_secondary_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"ControlAltFillColorSecondaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush subtle_secondary_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SubtleFillColorSecondaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush divider_stroke_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"DividerStrokeColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush solid_background_base_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SolidBackgroundFillColorBaseBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush layer_fill_default_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"LayerFillColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush text_primary_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"TextFillColorPrimaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush text_secondary_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"TextFillColorSecondaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush text_tertiary_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"TextFillColorTertiaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush text_disabled_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"TextFillColorDisabledBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush accent_text_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"AccentTextFillColorPrimaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush accent_fill_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"AccentFillColorDefaultBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush text_on_accent_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"TextOnAccentFillColorPrimaryBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush success_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorSuccessBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush success_background_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorSuccessBackgroundBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush caution_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorCautionBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush caution_background_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorCautionBackgroundBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush critical_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorCriticalBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush critical_background_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return lookup_brush(L"SystemFillColorCriticalBackgroundBrush", theme);
}
inline winrt::Microsoft::UI::Xaml::Media::Brush danger_border_brush(
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    return resolve_effective_theme(theme) == winrt::Microsoft::UI::Xaml::ElementTheme::Dark
        ? rgba_brush(255, 153, 164, 140)
        : rgba_brush(196, 43, 28, 120);
}

// Live theme-binding helpers (apply immediately + refresh on Loaded and ActualThemeChanged).
template <typename ApplyFn>
inline void bind_border(
    winrt::Microsoft::UI::Xaml::Controls::Border const& border,
    ApplyFn&& apply,
    winrt::Microsoft::UI::Xaml::ElementTheme initialTheme =
        winrt::Microsoft::UI::Xaml::ElementTheme::Default) noexcept {
    using winrt::Microsoft::UI::Xaml::ElementTheme;
    using winrt::Microsoft::UI::Xaml::FrameworkElement;
    if (!border) return;
    try {
        auto fn = std::forward<ApplyFn>(apply);
        auto firstTheme = initialTheme == ElementTheme::Default
            ? element_theme_or_default(border)
            : initialTheme;
        fn(border, firstTheme);
        auto weak = winrt::make_weak(border);
        border.ActualThemeChanged([weak, fn](FrameworkElement const& el, auto&&) {
            try {
                if (auto target = weak.get()) fn(target, el.ActualTheme());
            } catch (...) {}
        });
        border.Loaded([weak, fn](auto const&, auto&&) {
            try {
                if (auto target = weak.get()) fn(target, target.ActualTheme());
            } catch (...) {}
        });
    } catch (...) {}
}

inline void bind_card(
    winrt::Microsoft::UI::Xaml::Controls::Border const& card,
    winrt::Microsoft::UI::Xaml::ElementTheme initialTheme =
        winrt::Microsoft::UI::Xaml::ElementTheme::Default) noexcept {
    bind_border(
        card,
        [](winrt::Microsoft::UI::Xaml::Controls::Border const& target,
           winrt::Microsoft::UI::Xaml::ElementTheme theme) {
            target.Background(card_background_brush(theme));
            target.BorderBrush(card_stroke_brush(theme));
        },
        initialTheme);
}

inline void bind_card_stroke(
    winrt::Microsoft::UI::Xaml::Controls::Border const& border,
    winrt::Microsoft::UI::Xaml::ElementTheme initialTheme =
        winrt::Microsoft::UI::Xaml::ElementTheme::Default) noexcept {
    bind_border(
        border,
        [](winrt::Microsoft::UI::Xaml::Controls::Border const& target,
           winrt::Microsoft::UI::Xaml::ElementTheme theme) {
            target.BorderBrush(card_stroke_brush(theme));
        },
        initialTheme);
}

inline void bind_text_brush(
    winrt::Microsoft::UI::Xaml::Controls::TextBlock const& target,
    wchar_t const* resourceKey,
    winrt::Microsoft::UI::Xaml::ElementTheme initialTheme =
        winrt::Microsoft::UI::Xaml::ElementTheme::Default) noexcept {
    using winrt::Microsoft::UI::Xaml::ElementTheme;
    using winrt::Microsoft::UI::Xaml::FrameworkElement;
    if (!target || !resourceKey || !*resourceKey) return;
    try {
        auto keyOwned = std::wstring(resourceKey);
        auto firstTheme = initialTheme == ElementTheme::Default
            ? element_theme_or_default(target)
            : initialTheme;
        target.Foreground(lookup_brush(keyOwned.c_str(), firstTheme));
        auto weak = winrt::make_weak(target);
        target.ActualThemeChanged([weak, keyOwned](FrameworkElement const& el, auto&&) {
            try {
                if (auto live = weak.get()) {
                    live.Foreground(lookup_brush(keyOwned.c_str(), el.ActualTheme()));
                }
            } catch (...) {}
        });
        target.Loaded([weak, keyOwned](auto const&, auto&&) {
            try {
                if (auto live = weak.get()) {
                    live.Foreground(lookup_brush(keyOwned.c_str(), live.ActualTheme()));
                }
            } catch (...) {}
        });
    } catch (...) {}
}

inline void bind_secondary_text(
    winrt::Microsoft::UI::Xaml::Controls::TextBlock const& target,
    winrt::Microsoft::UI::Xaml::ElementTheme initialTheme =
        winrt::Microsoft::UI::Xaml::ElementTheme::Default) noexcept {
    bind_text_brush(target, L"TextFillColorSecondaryBrush", initialTheme);
}

} // namespace theme_brushes
