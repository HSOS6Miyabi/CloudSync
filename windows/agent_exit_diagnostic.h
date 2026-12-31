#pragma once
#include <cstdint>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>

namespace agent_exit {
constexpr bool abnormal(std::uint32_t code) noexcept { return (code & 0x80000000u) != 0; }

struct Evidence {
    std::string_view checkpoint;
    std::wstring lastStage;
    bool capabilities = false;
    std::uint32_t code = 0, pid = 0;

    // Never keep a view into the activity framer, or echo arbitrary stderr.
    bool consume(std::string_view line) noexcept {
        constexpr std::string_view prefix = "CloudSync connection checkpoint: ";
        if (!line.starts_with(prefix)) return false;
        line.remove_prefix(prefix.size());
        constexpr std::string_view keys[] = {
            "volume", "owner", "events", "root", "shell", "filter",
            "connected", "scope", "ready", "restore", "capabilities", "watch"
        };
        for (auto key : keys) {
            if (line == key) { checkpoint = key; break; }
        }
        return true;
    }
    std::wstring technical() const {
        if (!abnormal(code)) return {};
        std::wostringstream text;
        text << L"Agent exit: 0x" << std::uppercase << std::hex << std::setw(8)
             << std::setfill(L'0') << code << std::dec << L"\nPID: " << pid
             << L"\nConnection checkpoint: "
             << (checkpoint.empty() ? L"unknown" : std::wstring(checkpoint.begin(), checkpoint.end()))
             << L"\nLast startup stage: " << (lastStage.empty() ? L"unknown" : lastStage)
             << L"\nTransfer capabilities observed: " << (capabilities ? L"yes" : L"no");
        return text.str();
    }
};
}
