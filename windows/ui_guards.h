// Composable UI scope guards, monotonic async generation tokens, and path /
// diagnostic string hygiene helpers.
//
// Pure C++20 + STL by default; optional WinUI helpers are gated behind
// CLOUDSYNC_UI_GUARDS_WINUI so pure unit tests compile without WinRT/WinUI.
#pragma once

#ifndef CLOUDSYNC_UI_GUARDS_H
#define CLOUDSYNC_UI_GUARDS_H

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <cwctype>
#include <string>
#include <string_view>
#include <utility>

#ifdef CLOUDSYNC_UI_GUARDS_WINUI
#include <winrt/Microsoft.UI.Dispatching.h>
#endif

namespace ui_guards {

// RAII boolean scope guard (replaces ad-hoc ModalDialogGuard).
// Acquires `flag` if currently false and restores it to false on destruction
// or exception unwinding. Movable, non-copyable.
struct BoolScopeGuard {
    explicit BoolScopeGuard(bool& flag) noexcept {
        if (!flag) {
            flag = true;
            flag_ = &flag;
            acquired_ = true;
        }
    }

    BoolScopeGuard(BoolScopeGuard const&) = delete;
    BoolScopeGuard& operator=(BoolScopeGuard const&) = delete;

    BoolScopeGuard(BoolScopeGuard&& other) noexcept
        : flag_(std::exchange(other.flag_, nullptr)),
          acquired_(std::exchange(other.acquired_, false)) {}

    BoolScopeGuard& operator=(BoolScopeGuard&& other) noexcept {
        if (this != &other) {
            release();
            flag_ = std::exchange(other.flag_, nullptr);
            acquired_ = std::exchange(other.acquired_, false);
        }
        return *this;
    }

    ~BoolScopeGuard() noexcept { release(); }

    [[nodiscard]] bool acquired() const noexcept { return acquired_; }
    [[nodiscard]] explicit operator bool() const noexcept { return acquired_; }

    void release() noexcept {
        if (acquired_ && flag_ != nullptr) {
            *flag_ = false;
            acquired_ = false;
            flag_ = nullptr;
        }
    }

private:
    bool* flag_{nullptr};
    bool acquired_{false};
};

// Monotonic uint64_t generation counter for cancelling stale async replies.
// Token 0 is reserved as invalid/unissued; initial generation is 1.
struct GenerationGuard {
    using Token = std::uint64_t;

    struct Ticket {
        GenerationGuard const* owner{nullptr};
        Token value{0};

        [[nodiscard]] bool is_current() const noexcept {
            return owner != nullptr && owner->is_current(value);
        }
        [[nodiscard]] explicit operator bool() const noexcept { return is_current(); }
    };

    GenerationGuard() noexcept = default;
    GenerationGuard(GenerationGuard const&) = delete;
    GenerationGuard& operator=(GenerationGuard const&) = delete;
    GenerationGuard(GenerationGuard&&) = delete;
    GenerationGuard& operator=(GenerationGuard&&) = delete;

    [[nodiscard]] Token current() const noexcept {
        return generation_.load(std::memory_order_acquire);
    }

    // Advances the generation monotonically, invalidating all prior tokens,
    // and returns the newly active token.
    Token advance() noexcept {
        return generation_.fetch_add(1, std::memory_order_acq_rel) + 1;
    }

    void invalidate() noexcept { (void)advance(); }

    [[nodiscard]] bool is_current(Token token) const noexcept {
        return token != 0 && generation_.load(std::memory_order_acquire) == token;
    }

    // Issues a new generation ticket (invalidating older in-flight replies).
    [[nodiscard]] Ticket next_ticket() noexcept { return Ticket{this, advance()}; }

    // Captures the current generation without advancing it.
    [[nodiscard]] Ticket observe() const noexcept { return Ticket{this, current()}; }

private:
    std::atomic<Token> generation_{1};
};

// Strips Windows extended-length verbatim path prefixes:
//   \\?\UNC\server\share  -> \\server\share   (case-insensitive on UNC)
//   \\?\C:\path           -> C:\path
[[nodiscard]] inline std::wstring strip_verbatim_prefix(std::wstring_view path) {
    if (path.size() >= 8 && path.substr(0, 4) == L"\\\\?\\") {
        auto unc = path.substr(4, 4);
        if ((unc[0] == L'U' || unc[0] == L'u') &&
            (unc[1] == L'N' || unc[1] == L'n') &&
            (unc[2] == L'C' || unc[2] == L'c') &&
            unc[3] == L'\\') {
            std::wstring out;
            out.reserve(path.size() - 6);
            out.append(L"\\\\");
            out.append(path.substr(8));
            return out;
        }
    }
    if (path.size() >= 4 && path.substr(0, 4) == L"\\\\?\\") {
        return std::wstring(path.substr(4));
    }
    return std::wstring(path);
}

namespace detail {

[[nodiscard]] inline wchar_t ascii_lower(wchar_t ch) noexcept {
    if (ch >= L'A' && ch <= L'Z') {
        return static_cast<wchar_t>(ch - L'A' + L'a');
    }
    return ch;
}

[[nodiscard]] inline bool ascii_istarts_with(
    std::wstring_view haystack,
    std::size_t pos,
    std::wstring_view needle) noexcept {
    if (pos + needle.size() > haystack.size()) {
        return false;
    }
    for (std::size_t i = 0; i < needle.size(); ++i) {
        if (ascii_lower(haystack[pos + i]) != ascii_lower(needle[i])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] inline bool is_word_boundary_before(std::wstring_view text, std::size_t pos) noexcept {
    if (pos == 0) {
        return true;
    }
    const wchar_t prev = text[pos - 1];
    return !(std::iswalnum(static_cast<wint_t>(prev)) || prev == L'_');
}

[[nodiscard]] inline bool is_secret_value_char(wchar_t ch) noexcept {
    return ch != L' ' && ch != L'\t' && ch != L'\r' && ch != L'\n' &&
           ch != L';' && ch != L',' && ch != L'&' && ch != L'"' &&
           ch != L'\'' && ch != L')' && ch != L']' && ch != L'}';
}

[[nodiscard]] inline std::wstring trim_ws(std::wstring_view text) {
    std::size_t first = 0;
    while (first < text.size() && std::iswspace(static_cast<wint_t>(text[first]))) {
        ++first;
    }
    std::size_t last = text.size();
    while (last > first && std::iswspace(static_cast<wint_t>(text[last - 1]))) {
        --last;
    }
    return std::wstring(text.substr(first, last - first));
}

[[nodiscard]] inline std::wstring collapse_inline_spaces(std::wstring_view text) {
    std::wstring out;
    out.reserve(text.size());
    bool in_space = false;
    for (wchar_t ch : text) {
        if (ch == L' ' || ch == L'\t') {
            if (!out.empty() && !in_space) {
                out.push_back(L' ');
            }
            in_space = true;
        } else {
            out.push_back(ch);
            in_space = false;
        }
    }
    while (!out.empty() && out.back() == L' ') {
        out.pop_back();
    }
    return out;
}

// Redacts bearer tokens, Authorization/Cookie/Set-Cookie headers, and common
// key=secret query/header pairs without altering ordinary prose.
[[nodiscard]] inline std::wstring redact_secrets(std::wstring_view input) {
    static constexpr std::wstring_view kHeaderPrefixes[] = {
        L"authorization:",
        L"set-cookie:",
        L"cookie:",
    };
    static constexpr std::wstring_view kSecretKeys[] = {
        L"access_token",
        L"refresh_token",
        L"id_token",
        L"client_secret",
        L"api_key",
        L"wps_sid",
        L"cloudsync_token",
        L"restic_password",
        L"session_token",
        L"x-api-key",
        L"token",
        L"password",
        L"secret",
    };

    std::wstring out;
    out.reserve(input.size());

    std::size_t i = 0;
    while (i < input.size()) {
        // 1. Authorization: / Cookie: / Set-Cookie: header values (to end of line)
        bool matched_header = false;
        if (is_word_boundary_before(input, i)) {
            for (std::wstring_view hdr : kHeaderPrefixes) {
                if (ascii_istarts_with(input, i, hdr)) {
                    out.append(input.substr(i, hdr.size()));
                    out.append(L" [redacted]");
                    i += hdr.size();
                    while (i < input.size() && input[i] != L'\r' && input[i] != L'\n') {
                        ++i;
                    }
                    matched_header = true;
                    break;
                }
            }
        }
        if (matched_header) {
            continue;
        }

        // 2. Bearer <token>
        if (is_word_boundary_before(input, i) && ascii_istarts_with(input, i, L"bearer")) {
            std::size_t j = i + 6;
            if (j < input.size() && (input[j] == L' ' || input[j] == L'\t')) {
                while (j < input.size() && (input[j] == L' ' || input[j] == L'\t')) {
                    ++j;
                }
                if (j < input.size() && is_secret_value_char(input[j])) {
                    while (j < input.size() && is_secret_value_char(input[j])) {
                        ++j;
                    }
                    out.append(L"Bearer [redacted]");
                    i = j;
                    continue;
                }
            }
        }

        // 3. key=value or key: value for known credential keys
        bool matched_kv = false;
        if (is_word_boundary_before(input, i)) {
            for (std::wstring_view key : kSecretKeys) {
                if (!ascii_istarts_with(input, i, key)) {
                    continue;
                }
                std::size_t j = i + key.size();
                while (j < input.size() && (input[j] == L' ' || input[j] == L'\t')) {
                    ++j;
                }
                if (j < input.size() && (input[j] == L'=' || input[j] == L':')) {
                    const wchar_t sep = input[j];
                    ++j;
                    while (j < input.size() && (input[j] == L' ' || input[j] == L'\t')) {
                        ++j;
                    }
                    if (j < input.size() && is_secret_value_char(input[j])) {
                        while (j < input.size() && is_secret_value_char(input[j])) {
                            ++j;
                        }
                        out.append(input.substr(i, key.size()));
                        out.push_back(sep);
                        if (sep == L':') {
                            out.push_back(L' ');
                        }
                        out.append(L"[redacted]");
                        i = j;
                        matched_kv = true;
                        break;
                    }
                }
            }
        }
        if (matched_kv) {
            continue;
        }

        out.push_back(input[i]);
        ++i;
    }
    return out;
}

[[nodiscard]] inline std::wstring strip_stage_code_brackets(
    std::wstring text,
    std::wstring& technical_out) {
    std::size_t search_from = 0;
    while (search_from < text.size()) {
        const std::size_t open = text.find(L'[', search_from);
        if (open == std::wstring::npos) {
            break;
        }
        const std::size_t close = text.find(L']', open + 1);
        if (close == std::wstring::npos) {
            break;
        }
        const std::wstring_view inner(text.data() + open + 1, close - open - 1);
        const std::size_t slash = inner.find(L'/');
        bool is_stage_code = slash != std::wstring_view::npos && slash > 0 && slash + 1 < inner.size();
        if (is_stage_code) {
            for (wchar_t ch : inner) {
                if (!(std::iswalnum(static_cast<wint_t>(ch)) ||
                      ch == L'/' || ch == L'-' || ch == L'_' || ch == L'.')) {
                    is_stage_code = false;
                    break;
                }
            }
        }
        if (!is_stage_code) {
            search_from = close + 1;
            continue;
        }
        if (!technical_out.empty()) {
            technical_out.push_back(L'\n');
        }
        technical_out.append(text.data() + open, close - open + 1);
        text.erase(open, close - open + 1);
        search_from = open;
    }
    return collapse_inline_spaces(trim_ws(text));
}

} // namespace detail

struct SanitizedDiagnostic {
    std::wstring headline;
    std::wstring technical_detail;
};

// Splits raw diagnostic text into a clean user-facing headline (secrets redacted,
// [stage/code] tags removed, Diagnostic code: / 诊断代码： tails removed) and a
// separate technical_detail string (with secrets still redacted).
[[nodiscard]] inline SanitizedDiagnostic split_ui_diagnostic(std::wstring_view raw) {
    SanitizedDiagnostic result{};
    const std::wstring redacted = detail::redact_secrets(raw);

    static constexpr std::wstring_view kDiagMarkers[] = {
        L"诊断代码：",
        L"诊断代码:",
        L"Diagnostic code:",
        L"Diagnostic code：",
    };
    static constexpr std::wstring_view kTechOnlyLinePrefixes[] = {
        L"WPS 365 startup phase:",
        L"WPS 365 启动阶段：",
        L"Diagnostic code:",
        L"Diagnostic code：",
        L"诊断代码：",
        L"诊断代码:",
    };
    static constexpr std::wstring_view kStripLinePrefixes[] = {
        L"WPS 诊断：",
        L"WPS 诊断:",
        L"WPS diagnostic:",
        L"WPS diagnostic：",
    };

    std::size_t pos = 0;
    while (pos <= redacted.size()) {
        std::size_t nl = redacted.find(L'\n', pos);
        const bool has_nl = nl != std::wstring::npos;
        std::wstring_view raw_line = has_nl
            ? std::wstring_view(redacted).substr(pos, nl - pos)
            : std::wstring_view(redacted).substr(pos);
        if (!raw_line.empty() && raw_line.back() == L'\r') {
            raw_line.remove_suffix(1);
        }
        pos = has_nl ? (nl + 1) : (redacted.size() + 1);

        std::wstring line = detail::trim_ws(raw_line);
        if (line.empty()) {
            continue;
        }

        bool technical_only = false;
        for (std::wstring_view prefix : kTechOnlyLinePrefixes) {
            if (line.size() >= prefix.size() &&
                std::wstring_view(line).substr(0, prefix.size()) == prefix) {
                technical_only = true;
                break;
            }
        }
        if (technical_only) {
            if (!result.technical_detail.empty()) {
                result.technical_detail.push_back(L'\n');
            }
            result.technical_detail.append(line);
            continue;
        }

        for (std::wstring_view marker : kDiagMarkers) {
            const std::size_t mpos = line.find(marker);
            if (mpos != std::wstring::npos) {
                std::wstring tail = detail::trim_ws(std::wstring_view(line).substr(mpos));
                if (!tail.empty()) {
                    if (!result.technical_detail.empty()) {
                        result.technical_detail.push_back(L'\n');
                    }
                    result.technical_detail.append(tail);
                }
                line = detail::trim_ws(std::wstring_view(line).substr(0, mpos));
            }
        }

        line = detail::strip_stage_code_brackets(std::move(line), result.technical_detail);

        for (std::wstring_view prefix : kStripLinePrefixes) {
            if (line.size() >= prefix.size() &&
                std::wstring_view(line).substr(0, prefix.size()) == prefix) {
                line = detail::trim_ws(std::wstring_view(line).substr(prefix.size()));
                break;
            }
        }

        line = detail::collapse_inline_spaces(line);
        if (!line.empty()) {
            if (!result.headline.empty()) {
                result.headline.push_back(L' ');
            }
            result.headline.append(line);
        }
    }

    return result;
}

// Returns a clean, user-facing diagnostic headline with bearer/cookie secrets
// redacted, [stage/code] tokens removed, and Diagnostic code: / 诊断代码：
// tails stripped.
[[nodiscard]] inline std::wstring sanitize_ui_diagnostic(std::wstring_view raw) {
    return split_ui_diagnostic(raw).headline;
}

#ifdef CLOUDSYNC_UI_GUARDS_WINUI
// Optional WinUI dispatcher helper enabled only when WinRT headers are active.
inline bool enqueue_if_current(
    winrt::Microsoft::UI::Dispatching::DispatcherQueue const& queue,
    GenerationGuard::Ticket ticket,
    winrt::Microsoft::UI::Dispatching::DispatcherQueueHandler callback) {
    if (!queue || !ticket.is_current()) {
        return false;
    }
    return queue.TryEnqueue([ticket, cb = std::move(callback)]() {
        if (ticket.is_current()) {
            cb();
        }
    });
}
#endif

} // namespace ui_guards

#endif // CLOUDSYNC_UI_GUARDS_H
