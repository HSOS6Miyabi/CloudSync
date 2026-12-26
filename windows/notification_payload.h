#pragma once

#include <cstdint>
#include <deque>
#include <optional>
#include <string>
#include <utility>

namespace cs_notice {
enum class Kind { complete, attention, conflict, retained };

namespace detail {
inline void append_text(std::wstring& xml, std::wstring const& text, std::size_t limit) {
    for (std::size_t i = 0; i < text.size() && limit; ++i) {
        const auto c = static_cast<unsigned>(text[i]);
        if (c >= 0xd800 && c <= 0xdbff) {
            if (i + 1 == text.size() || text[i + 1] < 0xdc00 || text[i + 1] > 0xdfff)
                continue;
            if (limit < 2) break;
            xml.append(text, i, 2);
            ++i;
            limit -= 2;
            continue;
        }
        if ((c < 0x20 && c != 9 && c != 10 && c != 13) ||
            (c >= 0xdc00 && c <= 0xdfff) || c == 0xfffe || c == 0xffff || c > 0x10ffff)
            continue;
        const unsigned units = c > 0xffff ? 2 : 1;
        if (units > limit) break;
        limit -= units;
        switch (c) {
        case L'&': xml += L"&amp;"; break;
        case L'<': xml += L"&lt;"; break;
        case L'>': xml += L"&gt;"; break;
        case L'"': xml += L"&quot;"; break;
        case L'\'': xml += L"&apos;"; break;
        default: xml += text[i]; break;
        }
    }
}
} // namespace detail

// One per workspace. Keep only the text that Windows can actually display.
class NotificationThrottle {
    struct Warning { std::uint64_t at; std::wstring text; };
    std::deque<Warning> recent;
    std::optional<std::uint64_t> completed;
public:
    bool admit(Kind kind, std::wstring const& title, std::wstring const& body, std::uint64_t now) {
        while (!recent.empty() && now - recent.front().at >= 30000) recent.pop_front();
        if (kind == Kind::complete) {
            if (completed && now - *completed < 60000) return false;
            completed = now;
            return true;
        }
        std::wstring text;
        detail::append_text(text, title, 96);
        text += L"</text><text>";
        detail::append_text(text, body, 384);
        for (auto const& item : recent)
            if (item.text == text) return false;
        if (recent.size() == 64) recent.pop_front();
        recent.push_back({now, std::move(text)});
        return true;
    }
};

inline std::wstring payload(Kind kind, bool chinese, std::wstring const& title,
                            std::wstring const& message, std::wstring const& key) {
    if (key.empty() || key.size() > 128 ||
        key.find_first_not_of(L"0123456789abcdefABCDEF") != std::wstring::npos)
        return {};

    const auto activity = key + L".activity";
    const auto folder = key + L".folder";
    std::wstring xml = L"<toast launch=\"";
    xml += kind == Kind::complete ? folder : activity;
    xml += L"\"><visual><binding template=\"ToastGeneric\"><text>";
    detail::append_text(xml, title, 96);
    xml += L"</text><text>";
    detail::append_text(xml, message, 384);
    xml += L"</text></binding></visual><actions>";
    auto button = [&](const wchar_t* label, std::wstring const& args) {
        xml += L"<action activationType=\"foreground\" content=\"";
        xml += label;
        xml += L"\" arguments=\"" + args + L"\"/>";
    };
    button(chinese ? L"查看活动" : L"View activity", activity);
    button(chinese ? L"打开文件夹" : L"Open folder", folder);
    xml += L"</actions>";
    if (kind == Kind::complete) xml += L"<audio silent=\"true\"/>";
    xml += L"</toast>";
    return xml;
}
} // namespace cs_notice
