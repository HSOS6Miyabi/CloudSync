// Native WinUI 3 Fluent visual JSON configuration builder and pure C++
// validation/serialization engine for Microsoft OneDrive & Google Drive.
//
// Security & Reliability Invariants:
// - OAuth tokens and client secrets are NEVER written into the JSON file and
//   are NEVER read, logged, or echoed by this module.
// - Credential fields accept strictly validated environment variable NAMES
//   only (rejecting Bearer tokens, JWTs, spaces, '=', line breaks, and
//   non-identifier characters).
// - Live environment variable presence checks call
//   GetEnvironmentVariableW(name, nullptr, 0) without allocating any secret
//   buffer, returning only a boolean presence signal.
// - Output JSON file paths are verified to lie OUTSIDE both the local sync
//   folder and the index directory (case-insensitive Windows path overlap).
// - Define CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST to compile and test all
//   pure C++ logic without WinRT/WinUI headers.
#pragma once

#include <algorithm>
#include <atomic>
#include <array>
#include <cstdint>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>
#include "connection_security_settings.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#if defined(_MSC_VER)
#pragma comment(lib, "advapi32.lib")
#endif

#ifndef CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
#include <shobjidl.h>
#include <winrt/Microsoft.UI.Text.h>
#include <winrt/Microsoft.UI.Xaml.Automation.h>
#include <winrt/Microsoft.UI.Xaml.Controls.Primitives.h>
#include <winrt/Microsoft.UI.Xaml.Controls.h>
#include <winrt/Microsoft.UI.Xaml.Media.h>
#include <winrt/Microsoft.UI.Xaml.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.UI.h>
#include "connection_security_ui.h"
#endif

namespace cloud_drive_config_ui {

constexpr int google_drive_mode = 5;
constexpr int onedrive_mode = 6;

enum class CloudDriveAppOrigin { OfficialApp, CustomApp };

inline wchar_t const* official_onedrive_client_id() noexcept {
#ifdef CLOUDSYNC_OFFICIAL_ONEDRIVE_CLIENT_ID
    return CLOUDSYNC_OFFICIAL_ONEDRIVE_CLIENT_ID;
#else
    return L"";
#endif
}

inline wchar_t const* official_google_drive_client_id() noexcept {
#ifdef CLOUDSYNC_OFFICIAL_GDRIVE_CLIENT_ID
    return CLOUDSYNC_OFFICIAL_GDRIVE_CLIENT_ID;
#else
    return L"";
#endif
}

inline bool has_official_app(int mode) noexcept {
    if (mode == onedrive_mode) {
        return official_onedrive_client_id()[0] != L'\0';
    }
    if (mode == google_drive_mode) {
        return official_google_drive_client_id()[0] != L'\0';
    }
    return false;
}

inline wchar_t const* app_registration_portal_url(int mode) noexcept {
    if (mode == onedrive_mode) {
        return L"https://portal.azure.com/#view/Microsoft_AAD_RegisteredApps/ApplicationsListBlade";
    }
    if (mode == google_drive_mode) {
        return L"https://console.cloud.google.com/apis/credentials";
    }
    return L"";
}

// These are shared processor policy fields, not transport/authentication
// fields. The connection editor neither interprets nor silently discards them.
struct SharedProcessorFields {
    std::map<std::wstring,std::wstring> options,credentials;
};
inline bool shared_processor_option(std::wstring_view key){
    return key==L"transform_encrypt"||key==L"transform_compress"||key==L"transform_compress_level"||key==L"transform_rules"||key==L"transform_write_levels";
}
inline bool shared_processor_credential(std::wstring_view key){return key==L"transform_crypt_password"||key==L"transform_crypt_password2";}
struct OneDriveConfigDraft {
    SharedProcessorFields shared;
    connection_security_ui::Settings security;
    std::wstring account_type = L"auto";
    std::wstring tenant = L"common";
    std::wstring client_id;
    std::wstring root;
    std::wstring drive_id;
    bool use_access_token = false;
    std::wstring refresh_token_env = L"CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN";
    std::wstring access_token_env = L"CLOUDSYNC_ONEDRIVE_ACCESS_TOKEN";
    std::wstring client_secret_env;
};

struct GoogleDriveConfigDraft {
    SharedProcessorFields shared;
    connection_security_ui::Settings security;
    std::wstring root_id = L"root";
    std::wstring drive_id;
    bool use_access_token = false;
    std::wstring client_id_env = L"CLOUDSYNC_DRIVE_CLIENT_ID";
    std::wstring client_secret_env = L"CLOUDSYNC_DRIVE_CLIENT_SECRET";
    std::wstring refresh_token_env = L"CLOUDSYNC_DRIVE_REFRESH_TOKEN";
    std::wstring access_token_env = L"CLOUDSYNC_DRIVE_ACCESS_TOKEN";
};

struct EnvVarStatus {
    std::wstring credential_key;
    std::wstring env_name;
    bool required = true;
    bool valid_name = false;
    bool present = false;
};

namespace detail {

inline std::wstring trim_ws(std::wstring_view raw) {
    size_t first = 0;
    size_t last = raw.size();
    while (first < last && std::iswspace(raw[first])) ++first;
    while (last > first && std::iswspace(raw[last - 1])) --last;
    return std::wstring(raw.substr(first, last - first));
}

inline std::wstring ascii_lower(std::wstring_view raw) {
    std::wstring out(raw);
    for (auto& ch : out) {
        if (ch >= L'A' && ch <= L'Z') ch = static_cast<wchar_t>(ch + (L'a' - L'A'));
    }
    return out;
}

inline std::wstring lower_unicode(std::wstring value) {
    for (auto& ch : value) ch = static_cast<wchar_t>(std::towlower(ch));
    return value;
}

inline bool equals_ascii_ci(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        wchar_t ca = (a[i] >= L'A' && a[i] <= L'Z') ? static_cast<wchar_t>(a[i] + 32) : a[i];
        wchar_t cb = (b[i] >= L'A' && b[i] <= L'Z') ? static_cast<wchar_t>(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return true;
}

inline bool contains_ascii_ci(std::wstring_view haystack, std::wstring_view needle) noexcept {
    if (needle.empty() || needle.size() > haystack.size()) return false;
    for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
        if (equals_ascii_ci(haystack.substr(i, needle.size()), needle)) return true;
    }
    return false;
}

inline bool is_ascii_alpha(wchar_t ch) noexcept {
    return (ch >= L'A' && ch <= L'Z') || (ch >= L'a' && ch <= L'z');
}

inline bool is_ascii_digit(wchar_t ch) noexcept {
    return ch >= L'0' && ch <= L'9';
}

inline bool is_ascii_hex(wchar_t ch) noexcept {
    return is_ascii_digit(ch) || (ch >= L'a' && ch <= L'f') || (ch >= L'A' && ch <= L'F');
}

inline bool is_ascii_graphic(wchar_t ch) noexcept {
    return ch >= 0x21 && ch <= 0x7E;
}

inline bool is_windows_reserved_device_name(std::wstring_view segment) {
    auto dot = segment.find(L'.');
    auto stem = ascii_lower(dot == std::wstring_view::npos ? segment : segment.substr(0, dot));
    if (stem == L"con" || stem == L"prn" || stem == L"aux" || stem == L"nul") return true;
    if (stem.size() == 4 && (stem.starts_with(L"com") || stem.starts_with(L"lpt")) &&
        stem[3] >= L'1' && stem[3] <= L'9') {
        return true;
    }
    return false;
}

inline std::optional<std::string> utf16_to_utf8(std::wstring_view input) {
    if (input.empty()) return std::string{};
    if (input.size() > static_cast<size_t>(INT_MAX / 4)) return std::nullopt;
    int needed = ::WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::nullopt;
    std::string out(static_cast<size_t>(needed), '\0');
    int written = ::WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
        out.data(), needed, nullptr, nullptr);
    if (written != needed) return std::nullopt;
    return out;
}

inline std::optional<std::wstring> utf8_to_utf16(std::string_view input) {
    if (input.empty()) return std::wstring{};
    if (input.size() > static_cast<size_t>(INT_MAX)) return std::nullopt;
    int needed = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
        nullptr, 0);
    if (needed <= 0) return std::nullopt;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    int written = ::MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
        out.data(), needed);
    if (written != needed) return std::nullopt;
    return out;
}

inline std::string json_escape(std::string_view utf8) {
    std::string out;
    out.reserve(utf8.size() + 8);
    out.push_back('"');
    for (unsigned char ch : utf8) {
        switch (ch) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\b': out += "\\b"; break;
            case '\f': out += "\\f"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (ch < 0x20) {
                    static constexpr char hex[] = "0123456789abcdef";
                    out += "\\u00";
                    out.push_back(hex[(ch >> 4) & 0xF]);
                    out.push_back(hex[ch & 0xF]);
                } else {
                    out.push_back(static_cast<char>(ch));
                }
                break;
        }
    }
    out.push_back('"');
    return out;
}

inline void append_utf8_codepoint(std::string& out, uint32_t cp) {
    if (cp <= 0x7F) {
        out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FF) {
        out.push_back(static_cast<char>(0xC0 | ((cp >> 6) & 0x1F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0xFFFF) {
        out.push_back(static_cast<char>(0xE0 | ((cp >> 12) & 0x0F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    } else if (cp <= 0x10FFFF) {
        out.push_back(static_cast<char>(0xF0 | ((cp >> 18) & 0x07)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
        out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
    }
}

struct ParsedConfigObject {
    std::wstring backend, processor_family;
    std::map<std::wstring, std::wstring> options;
    std::map<std::wstring, std::wstring> credentials;
};

class StrictConfigJsonParser {
public:
    explicit StrictConfigJsonParser(std::string_view input) : input_(input) {
        if (input_.size() >= 3 &&
            static_cast<unsigned char>(input_[0]) == 0xEF &&
            static_cast<unsigned char>(input_[1]) == 0xBB &&
            static_cast<unsigned char>(input_[2]) == 0xBF) {
            pos_ = 3;
        }
    }

    bool parse(ParsedConfigObject& out, std::wstring& error) {
        skip_ws();
        if (!consume('{')) {
            error = L"Configuration file must be a JSON object.";
            return false;
        }
        bool seen_backend = false, seen_family = false;
        bool seen_options = false;
        bool seen_credentials = false;
        skip_ws();
        if (!peek('}')) {
            for (;;) {
                std::wstring key;
                if (!parse_string(key, error)) return false;
                skip_ws();
                if (!consume(':')) {
                    error = L"Expected ':' in JSON object.";
                    return false;
                }
                skip_ws();
                if (key == L"backend") {
                    if (seen_backend) {
                        error = L"Duplicate 'backend' key in JSON configuration.";
                        return false;
                    }
                    seen_backend = true;
                    if (!parse_string(out.backend, error)) return false;
                } else if (key == L"processor_family") {
                    if(seen_family){error=L"Duplicate processor_family field.";return false;}
                    seen_family=true;
                    if(!parse_string(out.processor_family,error))return false;
                } else if (key == L"options") {
                    if (seen_options) {
                        error = L"Duplicate 'options' key in JSON configuration.";
                        return false;
                    }
                    seen_options = true;
                    if (!parse_string_map(out.options, error)) return false;
                } else if (key == L"credentials") {
                    if (seen_credentials) {
                        error = L"Duplicate 'credentials' key in JSON configuration.";
                        return false;
                    }
                    seen_credentials = true;
                    if (!parse_string_map(out.credentials, error)) return false;
                } else {
                    error = L"Unexpected top-level key in JSON configuration (only backend, processor_family, options, and credentials are allowed).";
                    return false;
                }
                skip_ws();
                if (consume(',')) {
                    skip_ws();
                    continue;
                }
                break;
            }
        }
        if (!consume('}')) {
            error = L"Expected '}' at end of JSON configuration.";
            return false;
        }
        skip_ws();
        if (pos_ != input_.size()) {
            error = L"Unexpected trailing content after JSON object.";
            return false;
        }
        if(!seen_family||out.processor_family!=L"cloudsync"){error=L"Cloud-drive configuration requires processor_family cloudsync.";return false;}
        if (!seen_backend || out.backend.empty()) {
            error = L"Missing 'backend' field in JSON configuration.";
            return false;
        }
        return true;
    }

private:
    void skip_ws() noexcept {
        while (pos_ < input_.size()) {
            char c = input_[pos_];
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') ++pos_;
            else break;
        }
    }

    bool peek(char expected) const noexcept {
        return pos_ < input_.size() && input_[pos_] == expected;
    }

    bool consume(char expected) noexcept {
        if (!peek(expected)) return false;
        ++pos_;
        return true;
    }

    bool parse_hex4(uint16_t& value) noexcept {
        if (pos_ + 4 > input_.size()) return false;
        uint16_t acc = 0;
        for (int i = 0; i < 4; ++i) {
            char c = input_[pos_++];
            uint16_t digit = 0;
            if (c >= '0' && c <= '9') digit = static_cast<uint16_t>(c - '0');
            else if (c >= 'a' && c <= 'f') digit = static_cast<uint16_t>(c - 'a' + 10);
            else if (c >= 'A' && c <= 'F') digit = static_cast<uint16_t>(c - 'A' + 10);
            else return false;
            acc = static_cast<uint16_t>((acc << 4) | digit);
        }
        value = acc;
        return true;
    }

    bool parse_string(std::wstring& out, std::wstring& error) {
        if (!consume('"')) {
            error = L"Expected a JSON string value.";
            return false;
        }
        std::string utf8;
        while (pos_ < input_.size()) {
            unsigned char ch = static_cast<unsigned char>(input_[pos_++]);
            if (ch == '"') {
                auto wide = utf8_to_utf16(utf8);
                if (!wide) {
                    error = L"Invalid UTF-8 sequence in JSON string.";
                    return false;
                }
                out = std::move(*wide);
                return true;
            }
            if (ch < 0x20) {
                error = L"Unescaped control character in JSON string.";
                return false;
            }
            if (ch == '\\') {
                if (pos_ >= input_.size()) {
                    error = L"Incomplete escape sequence in JSON string.";
                    return false;
                }
                char esc = input_[pos_++];
                switch (esc) {
                    case '"': utf8.push_back('"'); break;
                    case '\\': utf8.push_back('\\'); break;
                    case '/': utf8.push_back('/'); break;
                    case 'b': utf8.push_back('\b'); break;
                    case 'f': utf8.push_back('\f'); break;
                    case 'n': utf8.push_back('\n'); break;
                    case 'r': utf8.push_back('\r'); break;
                    case 't': utf8.push_back('\t'); break;
                    case 'u': {
                        uint16_t u1 = 0;
                        if (!parse_hex4(u1)) {
                            error = L"Invalid \\u escape in JSON string.";
                            return false;
                        }
                        uint32_t cp = u1;
                        if (u1 >= 0xD800 && u1 <= 0xDBFF) {
                            if (pos_ + 2 > input_.size() || input_[pos_] != '\\' || input_[pos_ + 1] != 'u') {
                                error = L"Unpaired high surrogate in JSON string.";
                                return false;
                            }
                            pos_ += 2;
                            uint16_t u2 = 0;
                            if (!parse_hex4(u2) || u2 < 0xDC00 || u2 > 0xDFFF) {
                                error = L"Invalid low surrogate in JSON string.";
                                return false;
                            }
                            cp = 0x10000u + ((static_cast<uint32_t>(u1 - 0xD800u) << 10) |
                                             static_cast<uint32_t>(u2 - 0xDC00u));
                        } else if (u1 >= 0xDC00 && u1 <= 0xDFFF) {
                            error = L"Unexpected low surrogate in JSON string.";
                            return false;
                        }
                        append_utf8_codepoint(utf8, cp);
                        break;
                    }
                    default:
                        error = L"Unsupported escape sequence in JSON string.";
                        return false;
                }
            } else {
                utf8.push_back(static_cast<char>(ch));
            }
        }
        error = L"Unterminated JSON string.";
        return false;
    }

    bool parse_string_map(std::map<std::wstring, std::wstring>& out, std::wstring& error) {
        if (!consume('{')) {
            error = L"Expected a JSON object for options or credentials.";
            return false;
        }
        skip_ws();
        if (consume('}')) return true;
        for (;;) {
            std::wstring key;
            if (!parse_string(key, error)) return false;
            skip_ws();
            if (!consume(':')) {
                error = L"Expected ':' in JSON object.";
                return false;
            }
            skip_ws();
            std::wstring value;
            if (!parse_string(value, error)) return false;
            if (out.contains(key)) {
                error = L"Duplicate key inside JSON object.";
                return false;
            }
            out.emplace(std::move(key), std::move(value));
            skip_ws();
            if (consume(',')) {
                skip_ws();
                continue;
            }
            break;
        }
        if (!consume('}')) {
            error = L"Expected '}' at end of JSON object.";
            return false;
        }
        return true;
    }

    std::string_view input_;
    size_t pos_ = 0;
};

inline std::string serialize_config_object(
    std::string_view backend,
    std::vector<std::pair<std::string, std::string>> const& options,
    std::vector<std::pair<std::string, std::string>> const& credentials) {
    auto write_map = [](std::string& out, std::vector<std::pair<std::string, std::string>> const& entries) {
        if (entries.empty()) {
            out += "{}";
            return;
        }
        out += "{\n";
        for (size_t i = 0; i < entries.size(); ++i) {
            out += "    ";
            out += json_escape(entries[i].first);
            out += ": ";
            out += json_escape(entries[i].second);
            if (i + 1 < entries.size()) out.push_back(',');
            out.push_back('\n');
        }
        out += "  }";
    };

    std::string out;
    out.reserve(512);
    out += "{\n  \"backend\": ";
    out += json_escape(backend);
    out += ",\n  \"processor_family\": \"cloudsync\",\n  \"options\": ";
    write_map(out, options);
    out += ",\n  \"credentials\": ";
    write_map(out, credentials);
    out += "\n}\n";
    return out;
}

inline std::wstring normalize_path_key(std::wstring raw) {
    for (auto& ch : raw) {
        if (ch == L'/') ch = L'\\';
    }
    std::filesystem::path normalized = std::filesystem::path(raw).lexically_normal();
    std::wstring key = normalized.wstring();
    while (key.size() > 3 && key.back() == L'\\') key.pop_back();
    if (key.size() > 2 && key.starts_with(L"\\\\")) {
        while (key.size() > 2 && key.back() == L'\\') key.pop_back();
    }
    return lower_unicode(std::move(key));
}

inline bool lexical_path_within(std::wstring const& candidate, std::wstring const& parent) {
    auto c = normalize_path_key(candidate);
    auto p = normalize_path_key(parent);
    if (c.empty() || p.empty() || c.size() < p.size()) return false;
    if (c.compare(0, p.size(), p) != 0) return false;
    if (c.size() == p.size()) return true;
    if (p.back() == L'\\') return true;
    return c[p.size()] == L'\\';
}

inline std::wstring canonical_or_lexical(std::wstring const& raw) {
    std::error_code ec;
    auto abs = std::filesystem::absolute(std::filesystem::path(raw), ec);
    if (ec) return raw;
    auto canon = std::filesystem::weakly_canonical(abs, ec);
    return ec ? abs.lexically_normal().wstring() : canon.wstring();
}

} // namespace detail

// --- Strict credential environment-variable name validation -----------------
// NEVER echoes the rejected string in the returned error message.
inline std::wstring env_var_name_problem(std::wstring_view raw) {
    if (raw.empty()) {
        return L"Enter an environment variable name (for example CLOUDSYNC_ONEDRIVE_REFRESH_TOKEN).";
    }
    for (wchar_t ch : raw) {
        if (ch == L'\r' || ch == L'\n' || ch < 0x20 || ch == 0x7F) {
            return L"Environment variable names cannot contain line breaks or control characters.";
        }
    }
    if (detail::contains_ascii_ci(raw, L"bearer ")) {
        return L"Do not paste a Bearer token here. Enter only the environment variable name that stores the token.";
    }
    if (raw.starts_with(L"eyJ") || raw.find(L'.') != std::wstring_view::npos) {
        return L"Do not paste a JWT or literal secret here. Enter only an environment variable name (letters, digits, and underscores).";
    }
    for (wchar_t ch : raw) {
        if (ch == L' ' || ch == L'\t') {
            return L"Environment variable names cannot contain spaces. Do not paste a literal token here.";
        }
        if (ch == L'=') {
            return L"Environment variable names cannot contain '='. Enter only the variable name, not NAME=value.";
        }
    }
    if (raw.size() > 128) {
        return L"Environment variable name is too long (maximum 128 characters). Do not paste a literal secret.";
    }
    if (!detail::is_ascii_alpha(raw[0]) && raw[0] != L'_') {
        return L"Environment variable names must start with an ASCII letter or underscore (A-Z, a-z, _).";
    }
    for (size_t i = 1; i < raw.size(); ++i) {
        if (!detail::is_ascii_alpha(raw[i]) && !detail::is_ascii_digit(raw[i]) && raw[i] != L'_') {
            return L"Environment variable names may contain only ASCII letters, digits, and underscores (A-Z, a-z, 0-9, _).";
        }
    }
    if (detail::equals_ascii_ci(raw, L"CLOUDSYNC_MANAGED_MASTER")) {
        return L"CLOUDSYNC_MANAGED_MASTER is reserved and cannot be used for cloud drive credentials.";
    }
    return {};
}

inline bool is_valid_env_var_name(std::wstring_view raw) {
    return env_var_name_problem(raw).empty();
}

// --- Provider field validators (matching src/onedrive & src/google_drive) ---
inline bool is_valid_onedrive_account_type(std::wstring_view raw) noexcept {
    return raw == L"auto" || raw == L"personal" || raw == L"business";
}

inline bool is_valid_onedrive_tenant(std::wstring_view raw) noexcept {
    if (raw == L"common" || raw == L"consumers" || raw == L"organizations") return true;
    if (raw.size() != 36) return false;
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (raw[i] != L'-') return false;
        } else if (!detail::is_ascii_hex(raw[i])) {
            return false;
        }
    }
    return true;
}

inline bool is_valid_onedrive_id(std::wstring_view raw) noexcept {
    if (raw.empty() || raw.size() > 1024 || raw == L"." || raw == L"..") return false;
    for (wchar_t ch : raw) {
        if (!detail::is_ascii_graphic(ch)) return false;
        if (ch == L'/' || ch == L'\\' || ch == L'?' || ch == L'#' || ch == L'%') return false;
    }
    return true;
}

inline bool is_valid_onedrive_client_id(std::wstring_view raw) noexcept {
    if (raw.empty() || raw.size() > 256) return false;
    for (wchar_t ch : raw) {
        if (!detail::is_ascii_graphic(ch)) return false;
    }
    return true;
}

inline std::wstring onedrive_root_problem(std::wstring_view raw) {
    if (raw.empty()) return {};
    if (raw.front() == L'/' || raw.back() == L'/' || raw.find(L'\\') != std::wstring_view::npos) {
        return L"Use a relative OneDrive folder path separated by '/' without leading, trailing, or backslash separators.";
    }
    size_t start = 0;
    while (start <= raw.size()) {
        size_t slash = raw.find(L'/', start);
        std::wstring_view seg = (slash == std::wstring_view::npos)
                                    ? raw.substr(start)
                                    : raw.substr(start, slash - start);
        if (seg.empty() || seg == L"." || seg == L"..") {
            return L"OneDrive root path contains an empty or relative segment.";
        }
        if (seg.size() > 255 || seg.front() == L' ' || seg.back() == L' ' || seg.back() == L'.') {
            return L"OneDrive root path contains an unsupported folder name.";
        }
        for (wchar_t ch : seg) {
            if (ch < 0x20 || ch == 0x7F || ch == L'<' || ch == L'>' || ch == L':' ||
                ch == L'"' || ch == L'\\' || ch == L'|' || ch == L'?' || ch == L'*') {
                return L"OneDrive root path contains invalid characters.";
            }
        }
        if (detail::equals_ascii_ci(seg, L"desktop.ini") ||
            detail::equals_ascii_ci(seg, L".lock") ||
            detail::equals_ascii_ci(seg, L".cloudsync-work") ||
            seg.starts_with(L"~$") ||
            detail::contains_ascii_ci(seg, L"_vti_") ||
            detail::is_windows_reserved_device_name(seg)) {
            return L"OneDrive root path contains a reserved or unsupported folder name.";
        }
        if (slash == std::wstring_view::npos) break;
        start = slash + 1;
    }
    return {};
}

inline bool is_valid_google_drive_id(std::wstring_view raw) noexcept {
    if (raw.empty() || raw.size() > 256) return false;
    for (wchar_t ch : raw) {
        if (!detail::is_ascii_alpha(ch) && !detail::is_ascii_digit(ch) && ch != L'-' && ch != L'_') {
            return false;
        }
    }
    return true;
}

// --- Draft validators -------------------------------------------------------
inline std::wstring validate_onedrive_draft(OneDriveConfigDraft const& draft) {
    auto accountType = detail::trim_ws(draft.account_type);
    if (accountType.empty()) accountType = L"auto";
    if (!is_valid_onedrive_account_type(accountType)) {
        return L"OneDrive account type must be auto, personal, or business.";
    }
    auto tenant = detail::trim_ws(draft.tenant);
    if (tenant.empty()) tenant = L"common";
    if (!is_valid_onedrive_tenant(tenant)) {
        return L"OneDrive tenant must be common, consumers, organizations, or a valid tenant GUID.";
    }
    auto root = detail::trim_ws(draft.root);
    if (auto problem = onedrive_root_problem(root); !problem.empty()) {
        return problem;
    }
    auto driveId = detail::trim_ws(draft.drive_id);
    if (!driveId.empty() && !is_valid_onedrive_id(driveId)) {
        return L"OneDrive drive_id contains invalid characters.";
    }
    auto clientId = detail::trim_ws(draft.client_id);
    if (draft.use_access_token) {
        if (!clientId.empty() && !is_valid_onedrive_client_id(clientId)) {
            return L"OneDrive client_id contains invalid characters.";
        }
        if (auto problem = env_var_name_problem(draft.access_token_env); !problem.empty()) {
            return L"Access token env var: " + problem;
        }
    } else {
        if (!is_valid_onedrive_client_id(clientId)) {
            return L"Enter a valid Azure / Entra application client_id for OneDrive refresh-token sign-in.";
        }
        if (auto problem = env_var_name_problem(draft.refresh_token_env); !problem.empty()) {
            return L"Refresh token env var: " + problem;
        }
        if (!draft.client_secret_env.empty()) {
            if (auto problem = env_var_name_problem(draft.client_secret_env); !problem.empty()) {
                return L"Client secret env var: " + problem;
            }
        }
    }
    return {};
}

inline std::wstring validate_google_drive_draft(GoogleDriveConfigDraft const& draft) {
    auto rootId = detail::trim_ws(draft.root_id);
    if (!is_valid_google_drive_id(rootId)) {
        return L"Enter a valid Google Drive root_id (for example 'root' or a folder ID using letters, digits, '-' or '_').";
    }
    auto driveId = detail::trim_ws(draft.drive_id);
    if (!driveId.empty() && !is_valid_google_drive_id(driveId)) {
        return L"Enter a valid optional Google Shared Drive drive_id (letters, digits, '-' or '_').";
    }
    if (draft.use_access_token) {
        if (auto problem = env_var_name_problem(draft.access_token_env); !problem.empty()) {
            return L"Access token env var: " + problem;
        }
    } else {
        if (auto problem = env_var_name_problem(draft.client_id_env); !problem.empty()) {
            return L"Client ID env var: " + problem;
        }
        if (auto problem = env_var_name_problem(draft.client_secret_env); !problem.empty()) {
            return L"Client secret env var: " + problem;
        }
        if (auto problem = env_var_name_problem(draft.refresh_token_env); !problem.empty()) {
            return L"Refresh token env var: " + problem;
        }
    }
    return {};
}

// --- Case-insensitive Windows path overlap checks ---------------------------
inline bool paths_overlap(std::wstring const& a, std::wstring const& b) {
    auto lhs = detail::trim_ws(a);
    auto rhs = detail::trim_ws(b);
    if (lhs.empty() || rhs.empty()) return false;
    if (detail::lexical_path_within(lhs, rhs) || detail::lexical_path_within(rhs, lhs)) {
        return true;
    }
    auto canonA = detail::canonical_or_lexical(lhs);
    auto canonB = detail::canonical_or_lexical(rhs);
    return detail::lexical_path_within(canonA, canonB) || detail::lexical_path_within(canonB, canonA);
}

inline std::wstring validate_config_output_path(
    std::wstring const& config_path,
    std::wstring const& root_dir,
    std::wstring const& state_dir) {
    auto cfg = detail::trim_ws(config_path);
    if (cfg.empty()) {
        return L"Choose a .json file path outside the local sync folder and index directory.";
    }
    std::filesystem::path p(cfg);
    if (!p.is_absolute()) {
        return L"Configuration file path must be an absolute path.";
    }
    if (!detail::equals_ascii_ci(p.extension().wstring(), L".json")) {
        return L"Configuration file path must end with .json.";
    }
    std::error_code ec;
    if (std::filesystem::is_directory(p, ec) && !ec) {
        return L"Configuration file path points to an existing folder. Choose a .json file path instead.";
    }
    auto root = detail::trim_ws(root_dir);
    if (!root.empty() && paths_overlap(cfg, root)) {
        return L"Save the JSON configuration file outside the local sync folder so it is never synchronized.";
    }
    auto state = detail::trim_ws(state_dir);
    if (!state.empty() && paths_overlap(cfg, state)) {
        return L"Save the JSON configuration file outside the index directory.";
    }
    return {};
}

// --- Recommended directories & default config paths -------------------------
inline std::wstring default_onedrive_index_directory(
    std::wstring const& local_app_data_dir,
    std::wstring const& profile_id = L"default") {
    auto base = detail::trim_ws(local_app_data_dir);
    if (base.empty()) return {};
    auto profile = detail::trim_ws(profile_id);
    if (profile.empty()) profile = L"default";
    return (std::filesystem::path(base) / L"CloudSync" / L"OneDrive" / profile)
        .lexically_normal()
        .wstring();
}

inline std::wstring default_cloud_drive_config_path(
    std::wstring const& local_app_data_dir,
    int mode) {
    auto base = detail::trim_ws(local_app_data_dir);
    if (base.empty()) return {};
    wchar_t const* filename = (mode == onedrive_mode) ? L"onedrive.json" : L"google-drive.json";
    return (std::filesystem::path(base) / L"CloudSync" / L"configs" / filename)
        .lexically_normal()
        .wstring();
}

inline std::wstring shared_processor_problem(SharedProcessorFields const& fields){
    for(auto const& [key,value]:fields.options){
        if(!shared_processor_option(key))return L"Unsupported shared processor option.";
        if(key==L"transform_encrypt"&&value!=L"true"&&value!=L"false")return L"Invalid shared encryption setting.";
    }
    for(auto const& [key,value]:fields.credentials){
        if(!shared_processor_credential(key)||!env_var_name_problem(value).empty())return L"Shared encryption credentials require a protected environment reference, not inline secrets.";
    }
    if(auto i=fields.options.find(L"transform_encrypt");i!=fields.options.end()&&i->second==L"true"&&!fields.credentials.contains(L"transform_crypt_password"))return L"Enabled shared encryption requires a protected primary key reference.";
    return {};
}
// --- JSON serializer & parser -----------------------------------------------
inline std::string build_onedrive_json(OneDriveConfigDraft const& draft) {
    if (auto problem = validate_onedrive_draft(draft); !problem.empty()) {
        auto utf8Err = detail::utf16_to_utf8(problem);
        throw std::invalid_argument(utf8Err ? *utf8Err : "Invalid OneDrive configuration draft");
    }
    auto to_utf8 = [](std::wstring_view ws) -> std::string {
        auto converted = detail::utf16_to_utf8(ws);
        if (!converted) throw std::invalid_argument("Invalid Unicode string in OneDrive configuration");
        return *converted;
    };

    auto accountType = detail::trim_ws(draft.account_type);
    if (accountType.empty()) accountType = L"auto";
    auto tenant = detail::trim_ws(draft.tenant);
    if (tenant.empty()) tenant = L"common";
    auto clientId = detail::trim_ws(draft.client_id);
    auto root = detail::trim_ws(draft.root);
    auto driveId = detail::trim_ws(draft.drive_id);

    std::vector<std::pair<std::string, std::string>> options;
    options.emplace_back("account_type", to_utf8(accountType));
    options.emplace_back("tenant", to_utf8(tenant));
    if (!clientId.empty()) options.emplace_back("client_id", to_utf8(clientId));
    if (!root.empty()) options.emplace_back("root", to_utf8(root));
    if (!driveId.empty()) options.emplace_back("drive_id", to_utf8(driveId));

    std::vector<std::pair<std::string, std::string>> credentials;
    if (draft.use_access_token) {
        credentials.emplace_back("access_token", to_utf8(draft.access_token_env));
    } else {
        credentials.emplace_back("refresh_token", to_utf8(draft.refresh_token_env));
        if (!draft.client_secret_env.empty()) {
            credentials.emplace_back("client_secret", to_utf8(draft.client_secret_env));
        }
    }
    if(auto problem=shared_processor_problem(draft.shared);!problem.empty())throw std::invalid_argument(to_utf8(problem));
    for(auto const& [key,value]:draft.shared.options)options.emplace_back(to_utf8(key),to_utf8(value));
    connection_security_ui::Options securityOptions;
    connection_security_ui::write_options(securityOptions,draft.security,connection_security_ui::Transport::Http);
    for(auto const& [key,value]:securityOptions)options.emplace_back(to_utf8(key),to_utf8(value));
    for(auto const& [key,value]:draft.shared.credentials)credentials.emplace_back(to_utf8(key),to_utf8(value));
    return detail::serialize_config_object("onedrive", options, credentials);
}

inline std::string build_google_drive_json(GoogleDriveConfigDraft const& draft) {
    if (auto problem = validate_google_drive_draft(draft); !problem.empty()) {
        auto utf8Err = detail::utf16_to_utf8(problem);
        throw std::invalid_argument(utf8Err ? *utf8Err : "Invalid Google Drive configuration draft");
    }
    auto to_utf8 = [](std::wstring_view ws) -> std::string {
        auto converted = detail::utf16_to_utf8(ws);
        if (!converted) throw std::invalid_argument("Invalid Unicode string in Google Drive configuration");
        return *converted;
    };

    auto rootId = detail::trim_ws(draft.root_id);
    auto driveId = detail::trim_ws(draft.drive_id);

    std::vector<std::pair<std::string, std::string>> options;
    options.emplace_back("root_id", to_utf8(rootId));
    if (!driveId.empty()) options.emplace_back("drive_id", to_utf8(driveId));

    std::vector<std::pair<std::string, std::string>> credentials;
    if (draft.use_access_token) {
        credentials.emplace_back("access_token", to_utf8(draft.access_token_env));
    } else {
        credentials.emplace_back("client_id", to_utf8(draft.client_id_env));
        credentials.emplace_back("client_secret", to_utf8(draft.client_secret_env));
        credentials.emplace_back("refresh_token", to_utf8(draft.refresh_token_env));
    }
    if(auto problem=shared_processor_problem(draft.shared);!problem.empty())throw std::invalid_argument(to_utf8(problem));
    for(auto const& [key,value]:draft.shared.options)options.emplace_back(to_utf8(key),to_utf8(value));
    connection_security_ui::Options securityOptions;
    connection_security_ui::write_options(securityOptions,draft.security,connection_security_ui::Transport::Http);
    for(auto const& [key,value]:securityOptions)options.emplace_back(to_utf8(key),to_utf8(value));
    for(auto const& [key,value]:draft.shared.credentials)credentials.emplace_back(to_utf8(key),to_utf8(value));
    return detail::serialize_config_object("google-drive", options, credentials);
}

inline std::optional<OneDriveConfigDraft> parse_onedrive_json(
    std::string_view utf8_json,
    std::wstring* error_out = nullptr) {
    auto fail = [&](std::wstring msg) -> std::optional<OneDriveConfigDraft> {
        if (error_out) *error_out = std::move(msg);
        return std::nullopt;
    };
    detail::ParsedConfigObject parsed;
    std::wstring parseErr;
    detail::StrictConfigJsonParser parser(utf8_json);
    if (!parser.parse(parsed, parseErr)) return fail(std::move(parseErr));
    if (parsed.backend != L"onedrive") {
        return fail(L"Expected a JSON configuration with backend 'onedrive'.");
    }
    connection_security_ui::Settings security;
    try{
        connection_security_ui::reject_credentials(parsed.credentials);
        security=connection_security_ui::from_options(parsed.options);
        for(auto key:connection_security_ui::keys)parsed.options.erase(key);
    }catch(std::exception const&){
        return fail(L"Invalid connection security options; use true/false string options, not credential references.");
    }
    SharedProcessorFields shared;
    for(auto i=parsed.options.begin();i!=parsed.options.end();){if(shared_processor_option(i->first)){shared.options.emplace(*i);i=parsed.options.erase(i);}else ++i;}
    for(auto i=parsed.credentials.begin();i!=parsed.credentials.end();){if(shared_processor_credential(i->first)){shared.credentials.emplace(*i);i=parsed.credentials.erase(i);}else ++i;}
    if(auto problem=shared_processor_problem(shared);!problem.empty())return fail(std::move(problem));
    for (auto const& [key, val] : parsed.options) {
        (void)val;
        if (key != L"account_type" && key != L"tenant" && key != L"client_id" &&
            key != L"root" && key != L"drive_id") {
            return fail(L"Unknown OneDrive option or inline secret in options (use credentials for environment variable names).");
        }
    }
    for (auto const& [key, val] : parsed.credentials) {
        (void)val;
        if (key != L"access_token" && key != L"refresh_token" && key != L"client_secret") {
            return fail(L"Unsupported OneDrive credential key.");
        }
    }
    OneDriveConfigDraft draft;draft.shared=std::move(shared);draft.security=security;
    if (auto it = parsed.options.find(L"account_type"); it != parsed.options.end()) draft.account_type = it->second;
    if (auto it = parsed.options.find(L"tenant"); it != parsed.options.end()) draft.tenant = it->second;
    if (auto it = parsed.options.find(L"client_id"); it != parsed.options.end()) draft.client_id = it->second;
    if (auto it = parsed.options.find(L"root"); it != parsed.options.end()) draft.root = it->second;
    if (auto it = parsed.options.find(L"drive_id"); it != parsed.options.end()) draft.drive_id = it->second;

    const bool hasAccess = parsed.credentials.contains(L"access_token");
    const bool hasRefresh = parsed.credentials.contains(L"refresh_token");
    const bool hasSecret = parsed.credentials.contains(L"client_secret");
    if (!hasAccess && !hasRefresh) {
        return fail(L"OneDrive credentials must reference either refresh_token or access_token.");
    }
    if (hasAccess && !hasRefresh) {
        if (hasSecret) {
            return fail(L"OneDrive client_secret requires refresh_token.");
        }
        draft.use_access_token = true;
        draft.access_token_env = parsed.credentials.at(L"access_token");
    } else {
        draft.use_access_token = false;
        draft.refresh_token_env = parsed.credentials.at(L"refresh_token");
        if (hasSecret) draft.client_secret_env = parsed.credentials.at(L"client_secret");
        if (hasAccess) {
            if (auto prob = env_var_name_problem(parsed.credentials.at(L"access_token")); !prob.empty()) {
                return fail(L"Access token env var: " + prob);
            }
            draft.access_token_env = parsed.credentials.at(L"access_token");
        }
    }
    if (auto problem = validate_onedrive_draft(draft); !problem.empty()) {
        return fail(std::move(problem));
    }
    if (error_out) error_out->clear();
    return draft;
}

inline std::optional<GoogleDriveConfigDraft> parse_google_drive_json(
    std::string_view utf8_json,
    std::wstring* error_out = nullptr) {
    auto fail = [&](std::wstring msg) -> std::optional<GoogleDriveConfigDraft> {
        if (error_out) *error_out = std::move(msg);
        return std::nullopt;
    };
    detail::ParsedConfigObject parsed;
    std::wstring parseErr;
    detail::StrictConfigJsonParser parser(utf8_json);
    if (!parser.parse(parsed, parseErr)) return fail(std::move(parseErr));
    if (parsed.backend != L"google-drive") {
        return fail(L"Expected a JSON configuration with backend 'google-drive'.");
    }
    connection_security_ui::Settings security;
    try{
        connection_security_ui::reject_credentials(parsed.credentials);
        security=connection_security_ui::from_options(parsed.options);
        for(auto key:connection_security_ui::keys)parsed.options.erase(key);
    }catch(std::exception const&){
        return fail(L"Invalid connection security options; use true/false string options, not credential references.");
    }
    SharedProcessorFields shared;
    for(auto i=parsed.options.begin();i!=parsed.options.end();){if(shared_processor_option(i->first)){shared.options.emplace(*i);i=parsed.options.erase(i);}else ++i;}
    for(auto i=parsed.credentials.begin();i!=parsed.credentials.end();){if(shared_processor_credential(i->first)){shared.credentials.emplace(*i);i=parsed.credentials.erase(i);}else ++i;}
    if(auto problem=shared_processor_problem(shared);!problem.empty())return fail(std::move(problem));
    for (auto const& [key, val] : parsed.options) {
        (void)val;
        if (key != L"root_id" && key != L"drive_id") {
            return fail(L"Google Drive options may contain only root_id and optional drive_id.");
        }
    }
    if (!parsed.options.contains(L"root_id")) {
        return fail(L"Google Drive configuration requires options.root_id.");
    }
    GoogleDriveConfigDraft draft;draft.shared=std::move(shared);draft.security=security;
    draft.root_id = parsed.options.at(L"root_id");
    if (auto it = parsed.options.find(L"drive_id"); it != parsed.options.end()) {
        draft.drive_id = it->second;
    }

    const bool accessOnly = parsed.credentials.size() == 1 && parsed.credentials.contains(L"access_token");
    const bool offlineSet = parsed.credentials.size() == 3 &&
                            parsed.credentials.contains(L"client_id") &&
                            parsed.credentials.contains(L"client_secret") &&
                            parsed.credentials.contains(L"refresh_token");
    if (!accessOnly && !offlineSet) {
        return fail(L"Google Drive credentials must reference either access_token alone or client_id, client_secret, and refresh_token.");
    }
    if (accessOnly) {
        draft.use_access_token = true;
        draft.access_token_env = parsed.credentials.at(L"access_token");
    } else {
        draft.use_access_token = false;
        draft.client_id_env = parsed.credentials.at(L"client_id");
        draft.client_secret_env = parsed.credentials.at(L"client_secret");
        draft.refresh_token_env = parsed.credentials.at(L"refresh_token");
    }
    if (auto problem = validate_google_drive_draft(draft); !problem.empty()) {
        return fail(std::move(problem));
    }
    if (error_out) error_out->clear();
    return draft;
}

// --- File I/O helpers (pure C++) --------------------------------------------
inline std::optional<std::string> read_json_file(
    std::filesystem::path const& path,
    std::wstring& error_out) {
    error_out.clear();
    std::error_code ec;
    if (!std::filesystem::is_regular_file(path, ec) || ec) {
        error_out = L"Configuration file does not exist or is not a regular file.";
        return std::nullopt;
    }
    auto size = std::filesystem::file_size(path, ec);
    if (ec || size > 1024 * 1024) {
        error_out = L"Configuration file is unreadable or exceeds 1 MiB.";
        return std::nullopt;
    }
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error_out = L"Cannot open configuration file for reading.";
        return std::nullopt;
    }
    std::string data((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (!in && !in.eof()) {
        error_out = L"Failed while reading configuration file.";
        return std::nullopt;
    }
    return data;
}

// Creation is no-clobber. An edit may replace only the precise prior
// accepted CloudSync-family document, never a foreign/missing-family file.
inline bool save_json_file(std::filesystem::path const& path,std::string_view utf8_json,std::wstring& error_out,
    std::optional<std::string> const& expected_existing={}) {
    error_out.clear();
    std::filesystem::path staged;
    HANDLE output=INVALID_HANDLE_VALUE;bool ownedStaged=false;
    try {
        detail::ParsedConfigObject next;detail::StrictConfigJsonParser nextParser(utf8_json);
        if(!nextParser.parse(next,error_out))return false;
        if(next.backend==L"onedrive"){if(!parse_onedrive_json(utf8_json,&error_out))return false;}
        else if(next.backend==L"google-drive"){if(!parse_google_drive_json(utf8_json,&error_out))return false;}
        else{error_out=L"Unsupported cloud drive configuration.";return false;}
        auto matches_prior=[&](){
            if(!expected_existing)return true;
            std::wstring err;auto raw=read_json_file(path,err);if(!raw||*raw!=*expected_existing)return false;
            detail::ParsedConfigObject prior;detail::StrictConfigJsonParser parser(*raw);
            return parser.parse(prior,err)&&prior.backend==next.backend;
        };
        if(!matches_prior()){error_out=L"Existing configuration changed or has a different preprocessor family. No file was replaced.";return false;}
        auto parent=path.parent_path();if(parent.empty())parent=L".";
        std::error_code ec;std::filesystem::create_directories(parent,ec);
        if(ec&&!std::filesystem::is_directory(parent)){error_out=L"Could not create parent directory for the configuration file.";return false;}
        static std::atomic_uint64_t serial{0};
        for(int attempt=0;attempt<16&&output==INVALID_HANDLE_VALUE;++attempt){
            staged=parent/(L".cs-config-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(GetTickCount64())+L"-"+std::to_wstring(++serial)+L".tmp");
            output=CreateFileW(staged.c_str(),GENERIC_WRITE,0,nullptr,CREATE_NEW,FILE_ATTRIBUTE_NORMAL|FILE_FLAG_WRITE_THROUGH,nullptr);
            if(output==INVALID_HANDLE_VALUE&&GetLastError()!=ERROR_FILE_EXISTS&&GetLastError()!=ERROR_ALREADY_EXISTS){staged.clear();break;}
        }
        if(output==INVALID_HANDLE_VALUE){error_out=L"Could not create a private staged configuration.";return false;}
        ownedStaged=true;
        size_t offset=0;while(offset<utf8_json.size()){
            DWORD written=0;auto chunk=static_cast<DWORD>((std::min)(utf8_json.size()-offset,static_cast<size_t>(65536)));
            if(!WriteFile(output,utf8_json.data()+offset,chunk,&written,nullptr)||written!=chunk)throw std::runtime_error("Configuration write failed");
            offset+=written;
        }
        if(!FlushFileBuffers(output))throw std::runtime_error("Configuration flush failed");
        CloseHandle(output);output=INVALID_HANDLE_VALUE;
        if(!matches_prior()){error_out=L"Existing configuration changed during the edit. No file was replaced.";DeleteFileW(staged.c_str());return false;}
        if(!MoveFileExW(staged.c_str(),path.c_str(),MOVEFILE_WRITE_THROUGH|(expected_existing?MOVEFILE_REPLACE_EXISTING:0))){
            error_out=L"Could not publish configuration; an existing unverified file will not be overwritten.";DeleteFileW(staged.c_str());return false;
        }
        return true;
    }catch(...){if(output!=INVALID_HANDLE_VALUE)CloseHandle(output);if(ownedStaged&&!staged.empty())DeleteFileW(staged.c_str());error_out=L"Unexpected error while saving the JSON configuration file.";return false;}
}

// --- Live env-var presence checker (NEVER logs or exposes secrets) ----------
namespace detail {

struct ScopedWStringWipe {
    std::wstring& value;
    ~ScopedWStringWipe() noexcept {
        if (!value.empty()) {
            ::SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
        }
    }
};

inline bool read_registry_env_var_from_key(
    HKEY rootKey,
    wchar_t const* subKey,
    std::wstring const& name,
    std::wstring& valueOut) noexcept {
    try {
        valueOut.clear();
        DWORD type = 0;
        DWORD bytes = 0;
        LSTATUS rc = ::RegGetValueW(
            rootKey, subKey, name.c_str(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            &type, nullptr, &bytes);
        if (rc != ERROR_SUCCESS || bytes <= sizeof(wchar_t) || bytes > 65536) {
            return false;
        }
        std::wstring raw(bytes / sizeof(wchar_t) + 1, L'\0');
        ScopedWStringWipe rawWipe{raw};
        rc = ::RegGetValueW(
            rootKey, subKey, name.c_str(),
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
            &type, raw.data(), &bytes);
        if (rc != ERROR_SUCCESS || bytes <= sizeof(wchar_t)) {
            return false;
        }
        raw.resize(bytes / sizeof(wchar_t));
        while (!raw.empty() && raw.back() == L'\0') raw.pop_back();
        if (raw.empty()) return false;

        if (type == REG_EXPAND_SZ) {
            DWORD expandedLen = ::ExpandEnvironmentStringsW(raw.c_str(), nullptr, 0);
            if (expandedLen > 1 && expandedLen <= 32768) {
                std::wstring expanded(expandedLen, L'\0');
                ScopedWStringWipe expandedWipe{expanded};
                DWORD written = ::ExpandEnvironmentStringsW(raw.c_str(), expanded.data(), expandedLen);
                if (written > 1 && written <= expandedLen) {
                    expanded.resize(written - 1);
                    while (!expanded.empty() && expanded.back() == L'\0') expanded.pop_back();
                    if (!expanded.empty()) {
                        valueOut = expanded;
                        return true;
                    }
                }
            }
        }
        valueOut = raw;
        return !valueOut.empty();
    } catch (...) {
        return false;
    }
}

inline bool sync_registry_env_var_into_process(
    std::wstring const& key,
    HKEY userRoot = HKEY_CURRENT_USER,
    wchar_t const* userSubKey = L"Environment",
    HKEY machineRoot = HKEY_LOCAL_MACHINE,
    wchar_t const* machineSubKey = L"SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Environment") noexcept {
    try {
        std::wstring liveValue;
        ScopedWStringWipe valueWipe{liveValue};
        bool found = read_registry_env_var_from_key(userRoot, userSubKey, key, liveValue);
        if (!found && machineRoot && machineSubKey) {
            found = read_registry_env_var_from_key(machineRoot, machineSubKey, key, liveValue);
        }
        if (!found || liveValue.empty()) return false;
        ::SetEnvironmentVariableW(key.c_str(), liveValue.c_str());
        return ::GetEnvironmentVariableW(key.c_str(), nullptr, 0) > 1;
    } catch (...) {
        return false;
    }
}

} // namespace detail

inline bool check_env_var_present(std::wstring_view name) noexcept {
    try {
        if (!is_valid_env_var_name(name)) return false;
        std::wstring key(name);
        // Fast path: GetEnvironmentVariableW(..., nullptr, 0) checks the process
        // PEB without copying any secret bytes:
        //   0 -> variable not present
        //   1 -> variable exists but is empty
        // > 1 -> variable is present and non-empty
        if (::GetEnvironmentVariableW(key.c_str(), nullptr, 0) > 1) {
            return true;
        }
        // Fallback for live "Re-check environment": if the user defined the
        // variable via System Settings or `setx` after CloudSync started, read
        // HKCU\Environment and HKLM\...\Environment and propagate into the
        // current process (wiping temporary buffers with SecureZeroMemory) so
        // Test & Connect immediately see it without restarting CloudSync.
        return detail::sync_registry_env_var_into_process(key);
    } catch (...) {
        return false;
    }
}

inline std::vector<EnvVarStatus> inspect_onedrive_env_vars(OneDriveConfigDraft const& draft) {
    std::vector<EnvVarStatus> out;
    auto push = [&](wchar_t const* key, std::wstring const& name, bool required) {
        EnvVarStatus item;
        item.credential_key = key;
        item.env_name = name;
        item.required = required;
        item.valid_name = is_valid_env_var_name(name);
        item.present = item.valid_name && check_env_var_present(name);
        out.push_back(std::move(item));
    };
    if (draft.use_access_token) {
        push(L"access_token", draft.access_token_env, true);
    } else {
        push(L"refresh_token", draft.refresh_token_env, true);
        if (!draft.client_secret_env.empty()) {
            push(L"client_secret", draft.client_secret_env, false);
        }
    }
    return out;
}

inline std::vector<EnvVarStatus> inspect_google_drive_env_vars(GoogleDriveConfigDraft const& draft) {
    std::vector<EnvVarStatus> out;
    auto push = [&](wchar_t const* key, std::wstring const& name, bool required) {
        EnvVarStatus item;
        item.credential_key = key;
        item.env_name = name;
        item.required = required;
        item.valid_name = is_valid_env_var_name(name);
        item.present = item.valid_name && check_env_var_present(name);
        out.push_back(std::move(item));
    };
    if (draft.use_access_token) {
        push(L"access_token", draft.access_token_env, true);
    } else {
        push(L"client_id", draft.client_id_env, true);
        push(L"client_secret", draft.client_secret_env, true);
        push(L"refresh_token", draft.refresh_token_env, true);
    }
    return out;
}

inline std::vector<EnvVarStatus> inspect_config_file_env_vars(
    int mode,
    std::filesystem::path const& path,
    std::wstring* parse_error = nullptr) {
    std::wstring ioErr;
    auto raw = read_json_file(path, ioErr);
    if (!raw) {
        if (parse_error) *parse_error = ioErr;
        return {};
    }
    if (mode == onedrive_mode) {
        auto draft = parse_onedrive_json(*raw, parse_error);
        if (!draft) return {};
        return inspect_onedrive_env_vars(*draft);
    }
    if (mode == google_drive_mode) {
        auto draft = parse_google_drive_json(*raw, parse_error);
        if (!draft) return {};
        return inspect_google_drive_env_vars(*draft);
    }
    if (parse_error) *parse_error = L"Unsupported cloud drive mode.";
    return {};
}

// --- WinUI 3 Fluent Visual JSON Configuration Builder Dialog ----------------
#ifndef CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST
namespace ui_dialog_detail {

inline bool is_zh() noexcept {
    try {
        return ui::chinese();
    } catch (...) {
        return false;
    }
}

inline winrt::hstring pick_copy(wchar_t const* en, wchar_t const* zh) {
    return winrt::hstring(is_zh() ? zh : en);
}

inline winrt::Microsoft::UI::Xaml::Media::Brush theme_brush(
    wchar_t const* resourceKey,
    winrt::Microsoft::UI::Xaml::ElementTheme theme,
    winrt::Windows::UI::Color darkFallback,
    winrt::Windows::UI::Color lightFallback) {
    using namespace winrt;
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Media;
    try {
        if (auto app = Application::Current()) {
            auto themeKey = box_value(hstring(theme == ElementTheme::Dark ? L"Dark" : L"Light"));
            auto resKey = box_value(hstring(resourceKey));
            auto tryDict = [&](ResourceDictionary const& dict) -> Brush {
                if (!dict) return nullptr;
                if (auto td = dict.ThemeDictionaries()) {
                    if (auto foundTheme = td.TryLookup(themeKey)) {
                        if (auto themeDict = foundTheme.try_as<ResourceDictionary>()) {
                            if (auto found = themeDict.TryLookup(resKey)) {
                                if (auto b = found.try_as<Brush>()) return b;
                            }
                        }
                    }
                }
                if (auto found = dict.TryLookup(resKey)) {
                    if (auto b = found.try_as<Brush>()) return b;
                }
                return nullptr;
            };
            auto resources = app.Resources();
            if (auto b = tryDict(resources)) return b;
            if (auto merged = resources.MergedDictionaries()) {
                for (auto const& dict : merged) {
                    if (auto b = tryDict(dict)) return b;
                }
            }
        }
    } catch (...) {}
    return SolidColorBrush(theme == ElementTheme::Dark ? darkFallback : lightFallback);
}

inline winrt::Microsoft::UI::Xaml::Controls::Border fluent_card(
    winrt::Microsoft::UI::Xaml::UIElement const& child,
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    Border card;
    card.CornerRadius({8, 8, 8, 8});
    card.Padding({14, 12, 14, 14});
    card.BorderThickness({1, 1, 1, 1});
    card.Background(theme_brush(
        L"CardBackgroundFillColorDefaultBrush", theme,
        {18, 255, 255, 255}, {10, 0, 0, 0}));
    card.BorderBrush(theme_brush(
        L"CardStrokeColorDefaultBrush", theme,
        {32, 255, 255, 255}, {24, 0, 0, 0}));
    card.Child(child);
    return card;
}

inline winrt::Microsoft::UI::Xaml::Controls::TextBlock section_heading(winrt::hstring const& label) {
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    TextBlock t;
    t.Text(label);
    t.FontSize(14);
    t.FontWeight(winrt::Microsoft::UI::Text::FontWeights::SemiBold());
    t.TextWrapping(TextWrapping::Wrap);
    return t;
}

inline winrt::Microsoft::UI::Xaml::Controls::TextBlock hint_text(
    winrt::hstring const& label,
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    TextBlock t;
    t.Text(label);
    t.FontSize(12);
    t.TextWrapping(TextWrapping::Wrap);
    t.Foreground(theme_brush(
        L"TextFillColorSecondaryBrush", theme,
        {255, 206, 206, 206}, {255, 92, 92, 92}));
    return t;
}

inline std::wstring local_app_data_safe() {
    wchar_t buf[32768]{};
    DWORD n = ::GetEnvironmentVariableW(L"LOCALAPPDATA", buf, 32768);
    if (n == 0 || n >= 32768) return {};
    return std::wstring(buf, n);
}

inline std::optional<std::wstring> pick_json_save_path(
    std::wstring const& suggestedPath,
    int mode,
    HWND ownerHwnd = nullptr) {
    using namespace winrt;
    try {
        com_ptr<IFileSaveDialog> dialog;
        HRESULT hr = ::CoCreateInstance(
            CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER,
            __uuidof(IFileSaveDialog), dialog.put_void());
        if (FAILED(hr) || !dialog) return std::nullopt;
        DWORD opts = 0;
        if (SUCCEEDED(dialog->GetOptions(&opts))) {
            dialog->SetOptions(opts | FOS_FORCEFILESYSTEM | FOS_OVERWRITEPROMPT | FOS_PATHMUSTEXIST);
        }
        wchar_t const* filterLabel = ui::chinese() ? L"JSON 配置文件 (*.json)" : L"JSON Configuration (*.json)";
        COMDLG_FILTERSPEC filter[] = {{filterLabel, L"*.json"}};
        dialog->SetFileTypes(1, filter);
        dialog->SetDefaultExtension(L"json");
        std::filesystem::path suggested(detail::trim_ws(suggestedPath));
        std::wstring defaultName = suggested.filename().wstring();
        if (defaultName.empty()) {
            defaultName = (mode == onedrive_mode) ? L"onedrive.json" : L"google-drive.json";
        }
        dialog->SetFileName(defaultName.c_str());
        if (!suggested.parent_path().empty()) {
            std::error_code ec;
            if (std::filesystem::is_directory(suggested.parent_path(), ec) && !ec) {
                com_ptr<IShellItem> folderItem;
                if (SUCCEEDED(::SHCreateItemFromParsingName(
                        suggested.parent_path().c_str(), nullptr,
                        __uuidof(IShellItem), folderItem.put_void())) && folderItem) {
                    dialog->SetFolder(folderItem.get());
                }
            }
        }
        HWND owner = ownerHwnd ? ownerHwnd : ::GetActiveWindow();
        hr = dialog->Show(owner);
        if (FAILED(hr)) return std::nullopt;
        com_ptr<IShellItem> item;
        if (FAILED(dialog->GetResult(item.put())) || !item) return std::nullopt;
        PWSTR rawPath = nullptr;
        if (FAILED(item->GetDisplayName(SIGDN_FILESYSPATH, &rawPath)) || !rawPath) return std::nullopt;
        std::wstring result(rawPath);
        ::CoTaskMemFree(rawPath);
        return result;
    } catch (...) {
        return std::nullopt;
    }
}

inline void populate_env_status_panel(
    winrt::Microsoft::UI::Xaml::Controls::StackPanel const& panel,
    std::vector<EnvVarStatus> const& statuses,
    winrt::Microsoft::UI::Xaml::ElementTheme theme) {
    using namespace winrt;
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    panel.Children().Clear();
    auto okBrush = theme_brush(
        L"SystemFillColorSuccessBrush", theme,
        {255, 112, 225, 158}, {255, 15, 123, 15});
    auto warnBrush = theme_brush(
        L"SystemFillColorCautionBrush", theme,
        {255, 255, 205, 128}, {255, 157, 93, 0});
    auto errBrush = theme_brush(
        L"SystemFillColorCriticalBrush", theme,
        {255, 255, 163, 163}, {255, 196, 43, 28});

    for (auto const& item : statuses) {
        Grid row;
        row.ColumnSpacing(8);
        ColumnDefinition c0;
        c0.Width({0, GridUnitType::Auto});
        ColumnDefinition c1;
        c1.Width({1, GridUnitType::Star});
        row.ColumnDefinitions().Append(c0);
        row.ColumnDefinitions().Append(c1);

        FontIcon icon;
        icon.FontFamily(Media::FontFamily(L"Segoe Fluent Icons, Segoe MDL2 Assets"));
        icon.FontSize(13);
        icon.VerticalAlignment(VerticalAlignment::Center);

        TextBlock label;
        label.FontSize(12);
        label.TextWrapping(TextWrapping::Wrap);
        label.VerticalAlignment(VerticalAlignment::Center);
        Grid::SetColumn(label, 1);

        if (!item.valid_name) {
            icon.Glyph(L"\uEA39");
            icon.Foreground(errBrush);
            label.Foreground(errBrush);
            label.Text(hstring(
                item.credential_key + L": " +
                (is_zh() ? L"环境变量名无效（请勿粘贴明文令牌）"
                         : L"Invalid env var name (never paste literal secrets)")));
        } else if (item.present) {
            icon.Glyph(L"\uE73E");
            icon.Foreground(okBrush);
            label.Foreground(okBrush);
            label.Text(hstring(
                item.credential_key + L" -> " + item.env_name +
                (is_zh() ? L"（环境变量已设置）" : L" (set in environment)")));
        } else {
            icon.Glyph(L"\uE7BA");
            icon.Foreground(warnBrush);
            label.Foreground(warnBrush);
            label.Text(hstring(
                item.credential_key + L" -> " + item.env_name +
                (is_zh() ? L"（当前进程环境中未设置）" : L" (not set in current environment)")));
        }
        row.Children().Append(icon);
        row.Children().Append(label);
        panel.Children().Append(row);
    }
}

inline std::wstring translate_dialog_error(std::wstring const& msg) {
    try {
        constexpr std::wstring_view prefixes[] = {
            L"Access token env var: ",
            L"Refresh token env var: ",
            L"Client secret env var: ",
            L"Client ID env var: ",
        };
        for (auto pfx : prefixes) {
            if (msg.size() > pfx.size() && std::wstring_view(msg).substr(0, pfx.size()) == pfx) {
                return ui::tr(std::wstring(pfx)) + ui::tr(msg.substr(pfx.size()));
            }
        }
        return ui::tr(msg);
    } catch (...) {
        return msg;
    }
}

inline double compute_dialog_scroll_max_height(double ownerHeightDip) noexcept {
    if (!(ownerHeightDip > 0.0)) return 420.0;
    return std::clamp(ownerHeightDip - 220.0, 180.0, 500.0);
}

} // namespace ui_dialog_detail

inline winrt::fire_and_forget show_cloud_drive_config_dialog(
    winrt::Microsoft::UI::Xaml::XamlRoot const& xamlRoot,
    int mode,
    std::wstring const& currentPath,
    std::wstring const& rootDir,
    std::wstring const& stateDir,
    std::function<void(std::wstring const& savedPath)> onSaved,
    HWND ownerHwnd = nullptr,
    std::function<void()> onClosed = nullptr,
    CloudDriveAppOrigin preferredApp = CloudDriveAppOrigin::CustomApp) {
    using namespace winrt;
    using namespace winrt::Microsoft::UI::Xaml;
    using namespace winrt::Microsoft::UI::Xaml::Controls;
    using namespace winrt::Microsoft::UI::Xaml::Automation;

    struct OnClosedGuard {
        std::function<void()> cb;
        ~OnClosedGuard() {
            if (cb) {
                try { cb(); } catch (...) {}
            }
        }
    } closedGuard{std::move(onClosed)};

    if (!xamlRoot || (mode != onedrive_mode && mode != google_drive_mode)) co_return;

    struct DialogState {
        int mode = 0;
        bool isOneDrive = false;
        ElementTheme theme = ElementTheme::Default;
        HWND ownerHwnd = nullptr;
        std::wstring rootDirOwned;
        std::wstring stateDirOwned;
        std::wstring savedPath,priorPath;
        std::optional<std::string> priorRaw;
        SharedProcessorFields shared;
        std::unique_ptr<connection_security_card_ui::Card> security;

        ComboBox odAccountType{nullptr};
        TextBox odTenantBox{nullptr};
        TextBox odClientIdBox{nullptr};
        TextBox odRootBox{nullptr};
        TextBox odDriveIdBox{nullptr};
        TextBox gdRootIdBox{nullptr};
        TextBox gdDriveIdBox{nullptr};
        RadioButton authRefresh{nullptr};
        RadioButton authAccess{nullptr};
        TextBox refreshEnvBox{nullptr};
        TextBox accessEnvBox{nullptr};
        TextBox clientIdEnvBox{nullptr};
        TextBox clientSecretEnvBox{nullptr};
        StackPanel envStatusPanel{nullptr};
        TextBox savePathBox{nullptr};
        InfoBar errorBar{nullptr};
        ScrollViewer scroller{nullptr};

        OneDriveConfigDraft collect_od() const {
            OneDriveConfigDraft d;d.shared=shared;d.security=security->value();
            int idx = odAccountType ? odAccountType.SelectedIndex() : 0;
            d.account_type = (idx == 1) ? L"personal" : (idx == 2) ? L"business" : L"auto";
            d.tenant = odTenantBox ? detail::trim_ws(std::wstring(odTenantBox.Text())) : L"";
            d.client_id = odClientIdBox ? detail::trim_ws(std::wstring(odClientIdBox.Text())) : L"";
            d.root = odRootBox ? detail::trim_ws(std::wstring(odRootBox.Text())) : L"";
            d.drive_id = odDriveIdBox ? detail::trim_ws(std::wstring(odDriveIdBox.Text())) : L"";
            d.use_access_token = authAccess && authAccess.IsChecked() && authAccess.IsChecked().Value();
            d.refresh_token_env = refreshEnvBox ? detail::trim_ws(std::wstring(refreshEnvBox.Text())) : L"";
            d.access_token_env = accessEnvBox ? detail::trim_ws(std::wstring(accessEnvBox.Text())) : L"";
            d.client_secret_env = clientSecretEnvBox ? detail::trim_ws(std::wstring(clientSecretEnvBox.Text())) : L"";
            return d;
        }

        GoogleDriveConfigDraft collect_gd() const {
            GoogleDriveConfigDraft d;d.shared=shared;d.security=security->value();
            d.root_id = gdRootIdBox ? detail::trim_ws(std::wstring(gdRootIdBox.Text())) : L"";
            d.drive_id = gdDriveIdBox ? detail::trim_ws(std::wstring(gdDriveIdBox.Text())) : L"";
            d.use_access_token = authAccess && authAccess.IsChecked() && authAccess.IsChecked().Value();
            d.client_id_env = clientIdEnvBox ? detail::trim_ws(std::wstring(clientIdEnvBox.Text())) : L"";
            d.client_secret_env = clientSecretEnvBox ? detail::trim_ws(std::wstring(clientSecretEnvBox.Text())) : L"";
            d.refresh_token_env = refreshEnvBox ? detail::trim_ws(std::wstring(refreshEnvBox.Text())) : L"";
            d.access_token_env = accessEnvBox ? detail::trim_ws(std::wstring(accessEnvBox.Text())) : L"";
            return d;
        }

        void clear_error() const {
            if (errorBar) {
                errorBar.IsOpen(false);
                errorBar.Visibility(Visibility::Collapsed);
            }
        }

        void update_auth_visibility_and_badges() const {
            const bool useAccess = authAccess && authAccess.IsChecked() && authAccess.IsChecked().Value();
            if (isOneDrive) {
                if (refreshEnvBox) refreshEnvBox.Visibility(useAccess ? Visibility::Collapsed : Visibility::Visible);
                if (clientSecretEnvBox) clientSecretEnvBox.Visibility(useAccess ? Visibility::Collapsed : Visibility::Visible);
                if (accessEnvBox) accessEnvBox.Visibility(useAccess ? Visibility::Visible : Visibility::Collapsed);
                if (envStatusPanel) {
                    ui_dialog_detail::populate_env_status_panel(
                        envStatusPanel, inspect_onedrive_env_vars(collect_od()), theme);
                }
            } else {
                if (clientIdEnvBox) clientIdEnvBox.Visibility(useAccess ? Visibility::Collapsed : Visibility::Visible);
                if (clientSecretEnvBox) clientSecretEnvBox.Visibility(useAccess ? Visibility::Collapsed : Visibility::Visible);
                if (refreshEnvBox) refreshEnvBox.Visibility(useAccess ? Visibility::Collapsed : Visibility::Visible);
                if (accessEnvBox) accessEnvBox.Visibility(useAccess ? Visibility::Visible : Visibility::Collapsed);
                if (envStatusPanel) {
                    ui_dialog_detail::populate_env_status_panel(
                        envStatusPanel, inspect_google_drive_env_vars(collect_gd()), theme);
                }
            }
        }
    };

    auto state = std::make_shared<DialogState>();
    state->mode = mode;
    state->isOneDrive = (mode == onedrive_mode);
    state->ownerHwnd = ownerHwnd;
    state->rootDirOwned = rootDir;
    state->stateDirOwned = stateDir;
    auto onSavedOwned = std::move(onSaved);

    FrameworkElement ownerRoot{nullptr};
    try {
        ownerRoot = xamlRoot.Content().try_as<FrameworkElement>();
        if (ownerRoot) {
            state->theme = ownerRoot.ActualTheme();
        }
    } catch (...) {}

    OneDriveConfigDraft odDraft;
    GoogleDriveConfigDraft gdDraft;
    std::wstring initialSavePath = detail::trim_ws(currentPath);
    std::wstring loadWarningMessage;
    if (!initialSavePath.empty()) {
        std::wstring readErr;
        if (auto raw = read_json_file(std::filesystem::path(initialSavePath), readErr)) {
            std::wstring parseErr;
            if (state->isOneDrive) {
                if (auto parsed = parse_onedrive_json(*raw, &parseErr)) {
                    odDraft = std::move(*parsed);state->shared=odDraft.shared;state->priorPath=initialSavePath;state->priorRaw=*raw;
                } else {
                    loadWarningMessage = parseErr.empty()
                        ? std::wstring(L"Could not parse the existing OneDrive JSON configuration.")
                        : parseErr;
                }
            } else {
                if (auto parsed = parse_google_drive_json(*raw, &parseErr)) {
                    gdDraft = std::move(*parsed);state->shared=gdDraft.shared;state->priorPath=initialSavePath;state->priorRaw=*raw;
                } else {
                    loadWarningMessage = parseErr.empty()
                        ? std::wstring(L"Could not parse the existing Google Drive JSON configuration.")
                        : parseErr;
                }
            }
        } else {
            loadWarningMessage = readErr.empty()
                ? std::wstring(L"Could not read the existing JSON configuration file.")
                : readErr;
        }
    }
    if (state->isOneDrive && preferredApp == CloudDriveAppOrigin::OfficialApp &&
        has_official_app(mode) && odDraft.client_id.empty()) {
        odDraft.client_id = official_onedrive_client_id();
    }
    if (initialSavePath.empty()) {
        initialSavePath = default_cloud_drive_config_path(ui_dialog_detail::local_app_data_safe(), mode);
    }

    ContentDialog dialog;
    dialog.XamlRoot(xamlRoot);
    if (state->theme != ElementTheme::Default) dialog.RequestedTheme(state->theme);
    dialog.Title(box_value(state->isOneDrive
        ? ui_dialog_detail::pick_copy(L"Microsoft OneDrive JSON Configuration", L"Microsoft OneDrive JSON 配置")
        : ui_dialog_detail::pick_copy(L"Google Drive JSON Configuration", L"Google Drive JSON 配置")));
    dialog.PrimaryButtonText(ui_dialog_detail::pick_copy(L"Save JSON", L"保存 JSON"));
    dialog.CloseButtonText(ui_dialog_detail::pick_copy(L"Cancel", L"取消"));
    dialog.DefaultButton(ContentDialogButton::Primary);
    AutomationProperties::SetAutomationId(dialog, L"CloudDriveConfigDialog");

    StackPanel body;
    body.Spacing(12);
    body.HorizontalAlignment(HorizontalAlignment::Stretch);

    InfoBar securityNotice;
    securityNotice.Severity(InfoBarSeverity::Informational);
    securityNotice.IsClosable(false);
    securityNotice.IsOpen(true);
    securityNotice.Title(ui_dialog_detail::pick_copy(L"Credentials stay in environment variables", L"凭据仅保留在环境变量中"));
    securityNotice.Message(ui_dialog_detail::pick_copy(
        L"This builder writes only environment variable names into JSON. Never paste raw tokens or secrets.",
        L"此向导仅向 JSON 写入环境变量名称，绝不保存明文令牌或密钥。"));
    body.Children().Append(securityNotice);

    // --- Section 1: Account & Folder Scope ----------------------------------
    StackPanel scopeSection;
    scopeSection.Spacing(8);
    scopeSection.Children().Append(ui_dialog_detail::section_heading(
        ui_dialog_detail::pick_copy(L"1. Account & remote folder", L"1. 账号与云端目录")));

    if (state->isOneDrive) {
        state->odAccountType = ComboBox();
        state->odAccountType.HorizontalAlignment(HorizontalAlignment::Stretch);
        state->odAccountType.Header(box_value(ui_dialog_detail::pick_copy(L"Account type", L"账号类型")));
        state->odAccountType.Items().Append(box_value(ui_dialog_detail::pick_copy(L"Auto-detect (auto)", L"自动识别 (auto)")));
        state->odAccountType.Items().Append(box_value(ui_dialog_detail::pick_copy(L"Personal (personal)", L"个人版 (personal)")));
        state->odAccountType.Items().Append(box_value(ui_dialog_detail::pick_copy(L"Business / SharePoint (business)", L"企业版 (business)")));
        state->odAccountType.SelectedIndex(odDraft.account_type == L"personal" ? 1 : odDraft.account_type == L"business" ? 2 : 0);
        AutomationProperties::SetAutomationId(state->odAccountType, L"CloudDriveAccountType");
        scopeSection.Children().Append(state->odAccountType);

        state->odTenantBox = TextBox();
        state->odTenantBox.Header(box_value(ui_dialog_detail::pick_copy(L"Tenant", L"租户 (Tenant)")));
        state->odTenantBox.PlaceholderText(ui_dialog_detail::pick_copy(
            L"common, consumers, organizations, or Tenant GUID",
            L"common、consumers、organizations 或租户 GUID"));
        state->odTenantBox.Text(hstring(odDraft.tenant));
        AutomationProperties::SetAutomationId(state->odTenantBox, L"CloudDriveTenant");
        scopeSection.Children().Append(state->odTenantBox);

        state->odClientIdBox = TextBox();
        state->odClientIdBox.Header(box_value(ui_dialog_detail::pick_copy(L"Application (client) ID", L"应用客户端 ID (client_id)")));
        state->odClientIdBox.PlaceholderText(ui_dialog_detail::pick_copy(
            L"Required for refresh_token sign-in", L"使用 refresh_token 时必填"));
        state->odClientIdBox.Text(hstring(odDraft.client_id));
        AutomationProperties::SetAutomationId(state->odClientIdBox, L"CloudDriveClientId");
        scopeSection.Children().Append(state->odClientIdBox);

        state->odRootBox = TextBox();
        state->odRootBox.Header(box_value(ui_dialog_detail::pick_copy(L"Remote subfolder (optional)", L"云端子目录（可选）")));
        state->odRootBox.PlaceholderText(ui_dialog_detail::pick_copy(
            L"Leave blank for entire drive, e.g. Documents/CloudSync", L"留空同步整个云盘，例如 Documents/CloudSync"));
        state->odRootBox.Text(hstring(odDraft.root));
        AutomationProperties::SetAutomationId(state->odRootBox, L"CloudDriveRootPath");
        scopeSection.Children().Append(state->odRootBox);

        state->odDriveIdBox = TextBox();
        state->odDriveIdBox.Header(box_value(ui_dialog_detail::pick_copy(L"Drive ID (optional)", L"云盘 ID（可选）")));
        state->odDriveIdBox.PlaceholderText(ui_dialog_detail::pick_copy(L"Leave blank for default /me/drive", L"留空使用默认 /me/drive"));
        state->odDriveIdBox.Text(hstring(odDraft.drive_id));
        AutomationProperties::SetAutomationId(state->odDriveIdBox, L"CloudDriveDriveId");
        scopeSection.Children().Append(state->odDriveIdBox);
    } else {
        state->gdRootIdBox = TextBox();
        state->gdRootIdBox.Header(box_value(ui_dialog_detail::pick_copy(L"Root folder ID", L"根目录 ID (root_id)")));
        state->gdRootIdBox.PlaceholderText(L"root");
        state->gdRootIdBox.Text(hstring(gdDraft.root_id));
        AutomationProperties::SetAutomationId(state->gdRootIdBox, L"CloudDriveRootId");
        scopeSection.Children().Append(state->gdRootIdBox);

        state->gdDriveIdBox = TextBox();
        state->gdDriveIdBox.Header(box_value(ui_dialog_detail::pick_copy(L"Shared Drive ID (optional)", L"共享云端硬盘 ID（可选）")));
        state->gdDriveIdBox.PlaceholderText(ui_dialog_detail::pick_copy(L"Leave blank for My Drive", L"留空使用“我的云端硬盘”"));
        state->gdDriveIdBox.Text(hstring(gdDraft.drive_id));
        AutomationProperties::SetAutomationId(state->gdDriveIdBox, L"CloudDriveDriveId");
        scopeSection.Children().Append(state->gdDriveIdBox);
    }
    body.Children().Append(ui_dialog_detail::fluent_card(scopeSection, state->theme));
    state->security=std::make_unique<connection_security_card_ui::Card>(connection_security_ui::Transport::Http);
    state->security->set(state->isOneDrive?odDraft.security:gdDraft.security);
    body.Children().Append(ui_dialog_detail::fluent_card(state->security->panel,state->theme));

    // --- Section 2: Credential Env-Var Names + Live Badges ------------------
    StackPanel credSection;
    credSection.Spacing(8);
    credSection.Children().Append(ui_dialog_detail::section_heading(
        ui_dialog_detail::pick_copy(L"2. Credential environment variable names", L"2. 凭据环境变量名称")));

    state->authRefresh = RadioButton();
    state->authRefresh.GroupName(L"CloudDriveAuthMode");
    state->authRefresh.Content(box_value(ui_dialog_detail::pick_copy(
        L"OAuth refresh token (recommended)", L"OAuth 刷新令牌（推荐）")));
    AutomationProperties::SetAutomationId(state->authRefresh, L"CloudDriveAuthRefresh");

    state->authAccess = RadioButton();
    state->authAccess.GroupName(L"CloudDriveAuthMode");
    state->authAccess.Content(box_value(ui_dialog_detail::pick_copy(
        L"Short-lived access token", L"短期访问令牌 (access_token)")));
    AutomationProperties::SetAutomationId(state->authAccess, L"CloudDriveAuthAccess");

    const bool initialUseAccess = state->isOneDrive ? odDraft.use_access_token : gdDraft.use_access_token;
    state->authRefresh.IsChecked(!initialUseAccess);
    state->authAccess.IsChecked(initialUseAccess);
    credSection.Children().Append(state->authRefresh);
    credSection.Children().Append(state->authAccess);

    if (state->isOneDrive) {
        state->refreshEnvBox = TextBox();
        state->refreshEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Refresh token env var", L"刷新令牌环境变量名")));
        state->refreshEnvBox.Text(hstring(odDraft.refresh_token_env));
        AutomationProperties::SetAutomationId(state->refreshEnvBox, L"CloudDriveRefreshTokenEnv");
        credSection.Children().Append(state->refreshEnvBox);

        state->clientSecretEnvBox = TextBox();
        state->clientSecretEnvBox.Header(box_value(ui_dialog_detail::pick_copy(
            L"Client secret env var (optional, confidential apps only)",
            L"客户端密钥环境变量名（可选，仅机密应用）")));
        state->clientSecretEnvBox.Text(hstring(odDraft.client_secret_env));
        AutomationProperties::SetAutomationId(state->clientSecretEnvBox, L"CloudDriveClientSecretEnv");
        credSection.Children().Append(state->clientSecretEnvBox);

        state->accessEnvBox = TextBox();
        state->accessEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Access token env var", L"访问令牌环境变量名")));
        state->accessEnvBox.Text(hstring(odDraft.access_token_env));
        AutomationProperties::SetAutomationId(state->accessEnvBox, L"CloudDriveAccessTokenEnv");
        credSection.Children().Append(state->accessEnvBox);
    } else {
        state->clientIdEnvBox = TextBox();
        state->clientIdEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Client ID env var", L"客户端 ID 环境变量名")));
        state->clientIdEnvBox.Text(hstring(gdDraft.client_id_env));
        AutomationProperties::SetAutomationId(state->clientIdEnvBox, L"CloudDriveClientIdEnv");
        credSection.Children().Append(state->clientIdEnvBox);

        state->clientSecretEnvBox = TextBox();
        state->clientSecretEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Client secret env var", L"客户端密钥环境变量名")));
        state->clientSecretEnvBox.Text(hstring(gdDraft.client_secret_env));
        AutomationProperties::SetAutomationId(state->clientSecretEnvBox, L"CloudDriveClientSecretEnv");
        credSection.Children().Append(state->clientSecretEnvBox);

        state->refreshEnvBox = TextBox();
        state->refreshEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Refresh token env var", L"刷新令牌环境变量名")));
        state->refreshEnvBox.Text(hstring(gdDraft.refresh_token_env));
        AutomationProperties::SetAutomationId(state->refreshEnvBox, L"CloudDriveRefreshTokenEnv");
        credSection.Children().Append(state->refreshEnvBox);

        state->accessEnvBox = TextBox();
        state->accessEnvBox.Header(box_value(ui_dialog_detail::pick_copy(L"Access token env var", L"访问令牌环境变量名")));
        state->accessEnvBox.Text(hstring(gdDraft.access_token_env));
        AutomationProperties::SetAutomationId(state->accessEnvBox, L"CloudDriveAccessTokenEnv");
        credSection.Children().Append(state->accessEnvBox);
    }

    state->envStatusPanel = StackPanel();
    state->envStatusPanel.Spacing(4);
    AutomationProperties::SetAutomationId(state->envStatusPanel, L"CloudDriveEnvStatusPanel");
    credSection.Children().Append(state->envStatusPanel);

    Button recheckBtn;
    recheckBtn.Content(box_value(ui_dialog_detail::pick_copy(L"Re-check environment", L"重新检测环境变量")));
    AutomationProperties::SetAutomationId(recheckBtn, L"CloudDriveRecheckEnv");
    credSection.Children().Append(recheckBtn);
    body.Children().Append(ui_dialog_detail::fluent_card(credSection, state->theme));

    // --- Section 3: Save JSON Outside Sync Folder ---------------------------
    StackPanel saveSection;
    saveSection.Spacing(8);
    saveSection.Children().Append(ui_dialog_detail::section_heading(
        ui_dialog_detail::pick_copy(L"3. Save JSON outside sync & index folders", L"3. 将 JSON 保存到同步目录和索引目录之外")));

    state->savePathBox = TextBox();
    state->savePathBox.Header(box_value(ui_dialog_detail::pick_copy(L"Output JSON file path", L"JSON 输出路径")));
    state->savePathBox.Text(hstring(initialSavePath));
    state->savePathBox.TextWrapping(TextWrapping::Wrap);
    AutomationProperties::SetAutomationId(state->savePathBox, L"CloudDriveSavePath");

    Button browseSaveBtn;
    browseSaveBtn.Content(box_value(ui_dialog_detail::pick_copy(L"Browse…", L"浏览…")));
    browseSaveBtn.VerticalAlignment(VerticalAlignment::Bottom);
    browseSaveBtn.MinHeight(34);
    AutomationProperties::SetAutomationId(browseSaveBtn, L"CloudDriveBrowseSavePath");

    Grid saveRow;
    saveRow.ColumnSpacing(8);
    {
        ColumnDefinition c0;
        c0.Width({1, GridUnitType::Star});
        ColumnDefinition c1;
        c1.Width({0, GridUnitType::Auto});
        saveRow.ColumnDefinitions().Append(c0);
        saveRow.ColumnDefinitions().Append(c1);
    }
    saveRow.Children().Append(state->savePathBox);
    Grid::SetColumn(browseSaveBtn, 1);
    saveRow.Children().Append(browseSaveBtn);
    saveSection.Children().Append(saveRow);
    saveSection.Children().Append(ui_dialog_detail::hint_text(
        ui_dialog_detail::pick_copy(
            L"Keep the configuration JSON outside both the local sync folder and the index directory.",
            L"请将 JSON 配置文件保存在本地同步目录和索引目录之外，避免被同步或损坏。"),
        state->theme));
    body.Children().Append(ui_dialog_detail::fluent_card(saveSection, state->theme));

    state->errorBar = InfoBar();
    state->errorBar.Severity(InfoBarSeverity::Error);
    state->errorBar.IsClosable(false);
    state->errorBar.IsOpen(false);
    state->errorBar.Visibility(Visibility::Collapsed);
    AutomationProperties::SetAutomationId(state->errorBar, L"CloudDriveDialogError");

    // Every event lambda captures `state` by value (std::shared_ptr<DialogState>)
    // with ZERO coroutine-frame `[&]` captures to eliminate UAF during teardown.
    auto clearOnEdit = [state](auto&&, auto&&) { state->clear_error(); };
    if (state->odAccountType) state->odAccountType.SelectionChanged(clearOnEdit);
    if (state->odTenantBox) state->odTenantBox.TextChanged(clearOnEdit);
    if (state->odClientIdBox) state->odClientIdBox.TextChanged(clearOnEdit);
    if (state->odRootBox) state->odRootBox.TextChanged(clearOnEdit);
    if (state->odDriveIdBox) state->odDriveIdBox.TextChanged(clearOnEdit);
    if (state->gdRootIdBox) state->gdRootIdBox.TextChanged(clearOnEdit);
    if (state->gdDriveIdBox) state->gdDriveIdBox.TextChanged(clearOnEdit);
    if (state->savePathBox) state->savePathBox.TextChanged(clearOnEdit);
    state->authRefresh.Checked([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    state->authAccess.Checked([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    recheckBtn.Click([state](auto&&, auto&&) { state->update_auth_visibility_and_badges(); });
    if (state->refreshEnvBox) {
        state->refreshEnvBox.TextChanged([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    }
    if (state->accessEnvBox) {
        state->accessEnvBox.TextChanged([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    }
    if (state->clientIdEnvBox) {
        state->clientIdEnvBox.TextChanged([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    }
    if (state->clientSecretEnvBox) {
        state->clientSecretEnvBox.TextChanged([state](auto&&, auto&&) { state->clear_error(); state->update_auth_visibility_and_badges(); });
    }
    browseSaveBtn.Click([state](auto&&, auto&&) {
        if (!state->savePathBox) return;
        if (auto picked = ui_dialog_detail::pick_json_save_path(
                std::wstring(state->savePathBox.Text()), state->mode, state->ownerHwnd)) {
            state->clear_error();
            state->savePathBox.Text(hstring(*picked));
        }
    });
    state->update_auth_visibility_and_badges();

    state->scroller = ScrollViewer();
    state->scroller.Content(body);
    state->scroller.VerticalScrollBarVisibility(ScrollBarVisibility::Auto);
    state->scroller.HorizontalScrollBarVisibility(ScrollBarVisibility::Disabled);
    const double initialOwnerHeight = ownerRoot ? ownerRoot.ActualHeight() : 0.0;
    state->scroller.MaxHeight(ui_dialog_detail::compute_dialog_scroll_max_height(initialOwnerHeight));

    StackPanel dialogRoot;
    dialogRoot.Spacing(8);
    dialogRoot.HorizontalAlignment(HorizontalAlignment::Stretch);
    if (!loadWarningMessage.empty()) {
        InfoBar loadWarningBar;
        loadWarningBar.Severity(InfoBarSeverity::Warning);
        loadWarningBar.IsClosable(true);
        loadWarningBar.IsOpen(true);
        loadWarningBar.Title(ui_dialog_detail::pick_copy(
            L"Could not load existing JSON configuration",
            L"无法加载现有 JSON 配置文件"));
        loadWarningBar.Message(hstring(
            ui_dialog_detail::translate_dialog_error(loadWarningMessage) + L" " +
            (ui_dialog_detail::is_zh()
                ? L"当前显示默认值；直接保存到同一路径将覆盖原文件。"
                : L"Default values are shown; saving to the same path will overwrite the existing file.")));
        AutomationProperties::SetAutomationId(loadWarningBar, L"CloudDriveDialogLoadWarning");
        dialogRoot.Children().Append(loadWarningBar);
    }
    dialogRoot.Children().Append(state->errorBar);
    dialogRoot.Children().Append(state->scroller);
    dialog.Content(dialogRoot);

    // Dynamically adjust scroller MaxHeight on DPI / window resize using weak_ref.
    struct SizeChangedRevoker {
        FrameworkElement owner{nullptr};
        winrt::event_token token{};
        ~SizeChangedRevoker() {
            if (owner && token.value != 0) {
                try { owner.SizeChanged(token); } catch (...) {}
            }
        }
    } sizeChangedRevoker{};
    if (ownerRoot) {
        sizeChangedRevoker.owner = ownerRoot;
        auto weakScroller = winrt::make_weak(state->scroller);
        sizeChangedRevoker.token = ownerRoot.SizeChanged(
            [weakScroller](winrt::Windows::Foundation::IInspectable const&, SizeChangedEventArgs const& args) {
                if (auto sc = weakScroller.get()) {
                    sc.MaxHeight(ui_dialog_detail::compute_dialog_scroll_max_height(args.NewSize().Height));
                }
            });
    }

    dialog.PrimaryButtonClick([state](ContentDialog const&, ContentDialogButtonClickEventArgs const& args) {
        auto showError = [&state, &args](std::wstring const& msg) {
            if (state->errorBar) {
                state->errorBar.Title(ui_dialog_detail::pick_copy(L"Check configuration", L"请检查配置"));
                state->errorBar.Message(hstring(ui_dialog_detail::translate_dialog_error(msg)));
                state->errorBar.IsOpen(true);
                state->errorBar.Visibility(Visibility::Visible);
            }
            args.Cancel(true);
        };
        auto outPath = state->savePathBox ? detail::trim_ws(std::wstring(state->savePathBox.Text())) : std::wstring{};
        if (auto pathErr = validate_config_output_path(outPath, state->rootDirOwned, state->stateDirOwned); !pathErr.empty()) {
            showError(pathErr);
            return;
        }
        std::string jsonText;
        try {
            if (state->isOneDrive) {
                auto draft = state->collect_od();
                if (auto err = validate_onedrive_draft(draft); !err.empty()) {
                    showError(err);
                    return;
                }
                jsonText = build_onedrive_json(draft);
            } else {
                auto draft = state->collect_gd();
                if (auto err = validate_google_drive_draft(draft); !err.empty()) {
                    showError(err);
                    return;
                }
                jsonText = build_google_drive_json(draft);
            }
        } catch (std::exception const& e) {
            auto wide = detail::utf8_to_utf16(e.what());
            showError(wide ? *wide : L"Invalid cloud drive configuration.");
            return;
        }
        std::wstring ioErr;
        std::optional<std::string> expected;
        if(state->priorRaw&&detail::normalize_path_key(outPath)==detail::normalize_path_key(state->priorPath))expected=state->priorRaw;
        if (!save_json_file(std::filesystem::path(outPath), jsonText, ioErr,expected)) {
            showError(ioErr);
            return;
        }
        state->savedPath = std::move(outPath);
    });

    try {
        auto result = co_await dialog.ShowAsync();
        if (result == ContentDialogResult::Primary && !state->savedPath.empty() && onSavedOwned) {
            onSavedOwned(state->savedPath);
        }
    } catch (...) {}
}

#endif // CLOUDSYNC_CLOUD_DRIVE_CONFIG_PURE_TEST

} // namespace cloud_drive_config_ui
