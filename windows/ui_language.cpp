#include <iterator>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include "wps_startup_diagnostic.h"
#include "direct_deletion_notice.h"

namespace ui {

std::wstring_view lookup_view(std::wstring_view english) {
    static constexpr std::pair<std::wstring_view, std::wstring_view> kEntries[] = {
#include "ui_language_table.inc"
    };
    static const auto table = [] {
        std::unordered_map<std::wstring_view, std::wstring_view> m;
        m.reserve(std::size(kEntries) * 2);
        for (auto const& [k, v] : kEntries) m.emplace(k, v);
        return m;
    }();
    auto found = table.find(english);
    return found == table.end() ? std::wstring_view{} : found->second;
}

std::wstring tr_impl(std::wstring const& english) {
    auto exact = lookup_view(english);
    if (!exact.empty()) return std::wstring(exact);
    static constexpr std::pair<std::wstring_view, std::wstring_view> kPrefixes[] = {
#include "ui_language_prefixes.inc"
    };
    for (auto const& [prefix, replacement] : kPrefixes) {
        if (english.size() >= prefix.size() &&
            std::wstring_view(english).substr(0, prefix.size()) == prefix) {
            auto suffix = english.substr(prefix.size());
            return suffix.empty() ? std::wstring(replacement)
                                  : (std::wstring(replacement) + tr_impl(suffix));
        }
    }
    return english;
}

} // namespace ui
