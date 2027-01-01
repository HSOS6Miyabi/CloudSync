// CloudSync Explorer cloud thumbnail provider.
//
// IThumbnailProvider for the WPS 365 Files On-Demand workspace. For files
// inside a registered WPS sync root it asks the Desktop's authenticated
// loopback cloud-media server for the WPS native cloud thumbnail
// (`/v1/thumbnail/version` -> `/v1/thumbnail?max_edge=256`), which fetches the preview
// from WPS without downloading the file content. Already-local files prefer
// their actual local thumbnail (built-in image decoder / existing provider);
// only unavailable local thumbnail generation may fall back to WPS.
//
// Security notes:
//  * only files under a root recorded in HKCU\Software\CloudSync\Desktop
//    (or a profile below it) are sent to the local server;
//  * the access token is read from DPAPI-protected CloudMediaToken in the
//    profile's registry key, never from the endpoint file; the loopback
//    endpoint file contains only port, pid, profile and root;
//  * the endpoint pid must be alive; only 127.0.0.1 is contacted;
//  * cloud-only placeholders are not opened for local fallback (which could
//    trigger hydration/download) when the cloud request fails.
//
// The provider is registered per extension by windows/installer/register-shell.ps1.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <commoncontrols.h>
#include <thumbcache.h>
#include <winternl.h>
#include <cfapi.h>
#include <wincodec.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wrl/client.h>
#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cwctype>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <string_view>
#include <vector>
#include "shell_thumbnail_dispatch.h"

using Microsoft::WRL::ComPtr;

namespace {
constexpr CLSID kThumbnailClsid{0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x50}};
constexpr wchar_t kBaseSettings[] = L"Software\\CloudSync\\Desktop";
constexpr wchar_t kThumbSettings[] = L"Software\\CloudSync\\Thumbnail";
constexpr wchar_t kEndpointFile[] = L"cloud-media.endpoint.json";
constexpr wchar_t kTokenValue[] = L"CloudMediaToken";
constexpr wchar_t kTraceVariable[] = L"CLOUDSYNC_THUMBNAIL_TRACE";
constexpr DWORD kMaxSnapshotBytes = 64u * 1024u * 1024u;
constexpr DWORD kMaxThumbnailBytes = 8u * 1024u * 1024u;
constexpr DWORD kMaxEndpointBytes = 8192u;

HINSTANCE g_module = nullptr;
std::atomic<long> g_objects{0};

// Lightweight RAII resource guards so every Win32/GDI/WinHTTP/COM allocation
// is released deterministically across early returns and exception paths.
struct WinHandle {
    HANDLE value = INVALID_HANDLE_VALUE;
    WinHandle() = default;
    explicit WinHandle(HANDLE h) noexcept : value(h) {}
    ~WinHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    WinHandle(const WinHandle&) = delete;
    WinHandle& operator=(const WinHandle&) = delete;
    explicit operator bool() const noexcept { return value != nullptr && value != INVALID_HANDLE_VALUE; }
};

struct RegKeyHandle {
    HKEY value = nullptr;
    RegKeyHandle() = default;
    ~RegKeyHandle() { if (value) RegCloseKey(value); }
    RegKeyHandle(const RegKeyHandle&) = delete;
    RegKeyHandle& operator=(const RegKeyHandle&) = delete;
};

struct WinHttpHandle {
    HINTERNET value = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET h) noexcept : value(h) {}
    ~WinHttpHandle() { if (value) WinHttpCloseHandle(value); }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    explicit operator bool() const noexcept { return value != nullptr; }
};

struct GdiBitmap {
    HBITMAP value = nullptr;
    GdiBitmap() = default;
    explicit GdiBitmap(HBITMAP b) noexcept : value(b) {}
    ~GdiBitmap() { if (value) DeleteObject(value); }
    GdiBitmap(const GdiBitmap&) = delete;
    GdiBitmap& operator=(const GdiBitmap&) = delete;
    HBITMAP release() noexcept { HBITMAP out = value; value = nullptr; return out; }
};

struct ScreenDc {
    HDC value = nullptr;
    ScreenDc() noexcept : value(GetDC(nullptr)) {}
    ~ScreenDc() { if (value) ReleaseDC(nullptr, value); }
    ScreenDc(const ScreenDc&) = delete;
    ScreenDc& operator=(const ScreenDc&) = delete;
    explicit operator bool() const noexcept { return value != nullptr; }
};

struct MemoryDc {
    HDC value = nullptr;
    explicit MemoryDc(HDC compat) noexcept : value(compat ? CreateCompatibleDC(compat) : nullptr) {}
    ~MemoryDc() { if (value) DeleteDC(value); }
    MemoryDc(const MemoryDc&) = delete;
    MemoryDc& operator=(const MemoryDc&) = delete;
    explicit operator bool() const noexcept { return value != nullptr; }
};

struct IconHandle {
    HICON value = nullptr;
    IconHandle() = default;
    explicit IconHandle(HICON i) noexcept : value(i) {}
    ~IconHandle() { if (value) DestroyIcon(value); }
    IconHandle(const IconHandle&) = delete;
    IconHandle& operator=(const IconHandle&) = delete;
    explicit operator bool() const noexcept { return value != nullptr; }
};

struct CoTaskString {
    PWSTR value = nullptr;
    CoTaskString() = default;
    ~CoTaskString() { if (value) CoTaskMemFree(value); }
    CoTaskString(const CoTaskString&) = delete;
    CoTaskString& operator=(const CoTaskString&) = delete;
};

struct LocalBlobWipe {
    DATA_BLOB blob{};
    LocalBlobWipe() = default;
    ~LocalBlobWipe() {
        if (blob.pbData) {
            if (blob.cbData) SecureZeroMemory(blob.pbData, blob.cbData);
            LocalFree(blob.pbData);
        }
    }
    LocalBlobWipe(const LocalBlobWipe&) = delete;
    LocalBlobWipe& operator=(const LocalBlobWipe&) = delete;
};

struct StringWipe {
    std::string& value;
    explicit StringWipe(std::string& s) noexcept : value(s) {}
    ~StringWipe() {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size());
    }
    StringWipe(const StringWipe&) = delete;
    StringWipe& operator=(const StringWipe&) = delete;
};

struct WStringWipe {
    std::wstring& value;
    explicit WStringWipe(std::wstring& s) noexcept : value(s) {}
    ~WStringWipe() {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size() * sizeof(wchar_t));
    }
    WStringWipe(const WStringWipe&) = delete;
    WStringWipe& operator=(const WStringWipe&) = delete;
};

void trace(const wchar_t* message) {
    // Probe env length first so the disabled fast path avoids zeroing 64 KiB on stack.
    const DWORD needed = GetEnvironmentVariableW(kTraceVariable, nullptr, 0);
    if (!needed || needed > 32768) return;
    std::vector<wchar_t> file(needed + 1, L'\0');
    const DWORD n = GetEnvironmentVariableW(kTraceVariable, file.data(), static_cast<DWORD>(file.size()));
    if (!n || n >= file.size()) return;
    WinHandle handle(CreateFileW(file.data(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!handle) return;
    std::wstring line = message;
    line += L"\r\n";
    DWORD written = 0;
    WriteFile(handle.value, line.data(), static_cast<DWORD>(line.size() * sizeof(wchar_t)), &written, nullptr);
}

bool read_reg_dword(HKEY root, const std::wstring& key, const wchar_t* name, DWORD& out);

bool diag_enabled() {
    if (GetEnvironmentVariableW(L"CLOUDSYNC_THUMBNAIL_DIAG", nullptr, 0) > 0) return true;
    static std::atomic<ULONGLONG> cached_tick{0};
    static std::atomic<int> cached_flag{-1};
    const ULONGLONG now = GetTickCount64();
    const ULONGLONG prev = cached_tick.load(std::memory_order_relaxed);
    const int flag = cached_flag.load(std::memory_order_relaxed);
    if (flag >= 0 && now >= prev && (now - prev) < 2000u) {
        return flag != 0;
    }
    DWORD enabled = 0;
    const bool verbose = read_reg_dword(HKEY_CURRENT_USER, kThumbSettings, L"Diag", enabled) && enabled != 0;
    cached_flag.store(verbose ? 1 : 0, std::memory_order_relaxed);
    cached_tick.store(now, std::memory_order_relaxed);
    return verbose;
}

// Optional diagnostics for live Explorer/thumbcache debugging. Enable with
// HKCU\Software\CloudSync\Thumbnail\Diag = 1; messages never include tokens.
void diag_write(const std::wstring& message) {
    // Try beside the provider DLL first; fall back to the temp directory when
    // installed in a read-only location such as Program Files.
    std::vector<wchar_t> buf(32768, L'\0');
    const auto open_diag = [](const std::wstring& path) {
        return CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    };
    WinHandle handle;
    const auto module_length = GetModuleFileNameW(g_module, buf.data(), static_cast<DWORD>(buf.size()));
    if (module_length && module_length < buf.size()) {
        std::wstring file(buf.data(), module_length);
        auto slash = file.rfind(L'\\');
        if (slash != std::wstring::npos) file.resize(slash + 1);
        file += L"cloudsync-thumbnail-diag.log";
        handle.value = open_diag(file);
    }
    if (!handle) {
        const auto n = GetTempPathW(static_cast<DWORD>(buf.size()), buf.data());
        if (!n || n >= buf.size()) return;
        std::wstring file(buf.data(), n);
        file += L"cloudsync-thumbnail-diag.log";
        handle.value = open_diag(file);
    }
    if (!handle) return;
    std::wstring line = message + L"\r\n";
    DWORD written = 0;
    WriteFile(handle.value, line.data(), static_cast<DWORD>(line.size() * sizeof(wchar_t)), &written, nullptr);
}

#define DIAG_LOG(expr) do { if (diag_enabled()) diag_write(expr); } while (0)

std::wstring lower_copy(std::wstring value) {
    for (auto& c : value) c = static_cast<wchar_t>(towlower(c));
    return value;
}

bool same_ci(const std::wstring& a, const std::wstring& b) {
    return a.size() == b.size() && CompareStringOrdinal(a.data(), static_cast<int>(a.size()), b.data(), static_cast<int>(b.size()), TRUE) == CSTR_EQUAL;
}

std::wstring normalize_path(std::wstring p) {
    if (p.starts_with(L"\\\\?\\UNC\\")) p = L"\\\\" + p.substr(8);
    else if (p.starts_with(L"\\\\?\\")) p = p.substr(4);
    for (auto& c : p) if (c == L'/') c = L'\\';
    if (p.size() >= 3 && p[1] == L':' && p.find(L'~') != std::wstring::npos) {
        DWORD size = GetLongPathNameW(p.c_str(), nullptr, 0);
        if (size > 0 && size <= 32768) {
            std::vector<wchar_t> b(size);
            DWORD got = GetLongPathNameW(p.c_str(), b.data(), size);
            if (got > 0 && got < size) p.assign(b.data(), got);
        }
    }
    while (p.size() > 3 && p.back() == L'\\') p.pop_back();
    return p;
}

bool under_root(const std::wstring& p, const std::wstring& raw_root) {
    auto root = normalize_path(raw_root);
    if (root.empty() || p.empty()) return false;
    if (same_ci(p, root)) return true;
    if (p.size() <= root.size()) return false;
    if (CompareStringOrdinal(p.data(), static_cast<int>(root.size()), root.data(), static_cast<int>(root.size()), TRUE) != CSTR_EQUAL) return false;
    return root.back() == L'\\' || p[root.size()] == L'\\';
}

std::wstring relative_to_root(const std::wstring& p, const std::wstring& raw_root) {
    auto root = normalize_path(raw_root);
    if (!under_root(p, root) || p.size() <= root.size()) return {};
    size_t start = root.size();
    if (start < p.size() && p[start] == L'\\') ++start;
    auto rel = p.substr(start);
    for (auto& c : rel) if (c == L'\\') c = L'/';
    return rel;
}

std::wstring narrow_to_wide(const std::string& value) {
    if (value.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), n);
    return out;
}

std::string wide_to_utf8(const std::wstring& value) {
    if (value.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, value.data(), static_cast<int>(value.size()), out.data(), n, nullptr, nullptr);
    return out;
}

std::string url_encode(const std::string& bytes) {
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(bytes.size() * 3);
    for (unsigned char c : bytes) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') out.push_back(static_cast<char>(c));
        else { out.push_back('%'); out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
    }
    return out;
}

std::string json_escape(const std::string& value) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(value.size() + 8);
    for (unsigned char c : value) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\b') out += "\\b";
        else if (c == '\f') out += "\\f";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) { out += "\\u00"; out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
        else out.push_back(static_cast<char>(c));
    }
    return out;
}

bool json_unescape(const std::string& in, std::string& out) {
    out.clear();
    for (size_t i = 0; i < in.size(); ++i) {
        char c = in[i];
        if (c != '\\') { out.push_back(c); continue; }
        if (++i >= in.size()) return false;
        char e = in[i];
        switch (e) {
            case '"': case '\\': case '/': out.push_back(e); break;
            case 'b': out.push_back('\b'); break;
            case 'f': out.push_back('\f'); break;
            case 'n': out.push_back('\n'); break;
            case 'r': out.push_back('\r'); break;
            case 't': out.push_back('\t'); break;
            case 'u': {
                if (i + 4 >= in.size()) return false;
                unsigned code = 0;
                for (int k = 1; k <= 4; ++k) {
                    char h = in[i + k];
                    code <<= 4;
                    if (h >= '0' && h <= '9') code |= static_cast<unsigned>(h - '0');
                    else if (h >= 'a' && h <= 'f') code |= static_cast<unsigned>(h - 'a' + 10);
                    else if (h >= 'A' && h <= 'F') code |= static_cast<unsigned>(h - 'A' + 10);
                    else return false;
                }
                i += 4;
                // BMP only: enough for endpoint metadata and snapshot paths.
                wchar_t w = static_cast<wchar_t>(code);
                out += wide_to_utf8(std::wstring(1, w));
                break;
            }
            default: return false;
        }
    }
    return true;
}

// Minimal JSON scanners for the small endpoint document and one snapshot
// entry. They operate on bounded response bytes only.
bool json_string_field(const std::string& text, const char* key, std::wstring& out) {
    auto marker = std::string("\"") + key + "\"";
    auto pos = text.find(marker);
    if (pos == std::string::npos) return false;
    pos = text.find(':', pos + marker.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n')) ++pos;
    if (pos >= text.size() || text[pos] != '"') return false;
    ++pos;
    auto start = pos;
    while (pos < text.size() && text[pos] != '"') {
        if (text[pos] == '\\') { ++pos; if (pos >= text.size()) return false; }
        ++pos;
    }
    if (pos >= text.size()) return false;
    std::string decoded;
    if (!json_unescape(text.substr(start, pos - start), decoded)) return false;
    out = narrow_to_wide(decoded);
    return true;
}

bool json_unsigned_field(const std::string& text, const char* key, uint64_t& out) {
    auto marker = std::string("\"") + key + "\"";
    auto pos = text.find(marker);
    if (pos == std::string::npos) return false;
    pos = text.find(':', pos + marker.size());
    if (pos == std::string::npos) return false;
    ++pos;
    while (pos < text.size() && (text[pos] == ' ' || text[pos] == '\t' || text[pos] == '\r' || text[pos] == '\n')) ++pos;
    auto start = pos;
    while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') ++pos;
    if (pos == start || pos - start > 20) return false;
    uint64_t value = 0;
    for (auto i = start; i < pos; ++i) {
        auto digit = static_cast<uint64_t>(text[i] - '0');
        if (value > (UINT64_MAX - digit) / 10) return false;
        value = value * 10 + digit;
    }
    out = value;
    return true;
}

// Find the JSON object for one snapshot entry. Exact key first, then a
// case-insensitive key match (the shell may report a different casing than
// the index for case-insensitive volumes).
bool find_snapshot_entry(const std::string& body, const std::wstring& relative, std::string& object) {
    auto name = wide_to_utf8(relative);
    auto entries = body.find("\"entries\"");
    if (entries == std::string::npos) return false;
    auto open = body.find('{', entries + 9);
    if (open == std::string::npos) return false;
    size_t pos = open + 1;
    auto skip_ws = [&](size_t& at) { while (at < body.size() && (body[at] == ' ' || body[at] == '\t' || body[at] == '\r' || body[at] == '\n')) ++at; };
    auto skip_string = [&](size_t& at) -> bool {
        if (at >= body.size() || body[at] != '"') return false;
        ++at;
        while (at < body.size()) {
            if (body[at] == '\\') { at += 2; continue; }
            if (body[at] == '"') { ++at; return true; }
            ++at;
        }
        return false;
    };
    auto skip_value = [&](size_t& at) -> bool {
        skip_ws(at);
        if (at >= body.size()) return false;
        if (body[at] == '"') return skip_string(at);
        if (body[at] == '{' || body[at] == '[') {
            char close = body[at] == '{' ? '}' : ']';
            int depth = 0;
            while (at < body.size()) {
                char c = body[at];
                if (c == '"') { if (!skip_string(at)) return false; continue; }
                if (c == '{' || c == '[') ++depth;
                else if (c == '}' || c == ']') { --depth; if (depth == 0) { ++at; return c == close; } }
                ++at;
            }
            return false;
        }
        while (at < body.size() && body[at] != ',' && body[at] != '}' && body[at] != ']' && body[at] != ' ' && body[at] != '\r' && body[at] != '\n' && body[at] != '\t') ++at;
        return true;
    };
    while (pos < body.size()) {
        skip_ws(pos);
        if (pos >= body.size() || body[pos] == '}') return false;
        if (body[pos] != '"') return false;
        auto key_start = pos + 1;
        if (!skip_string(pos)) return false;
        const size_t key_len = pos - key_start - 1;
        const std::string_view key_raw(body.data() + key_start, key_len);
        skip_ws(pos);
        if (pos >= body.size() || body[pos] != ':') return false;
        ++pos;
        skip_ws(pos);
        auto value_start = pos;
        if (!skip_value(pos)) return false;
        auto value_end = pos;
        bool matched = false;
        if (key_raw.find('\\') == std::string_view::npos) {
            if (key_raw.size() == name.size()) {
                matched = (key_raw == name) || (_strnicmp(key_raw.data(), name.data(), name.size()) == 0);
            }
        } else {
            std::string key;
            if (!json_unescape(std::string(key_raw), key)) return false;
            matched = (key == name) || (key.size() == name.size() && _stricmp(key.c_str(), name.c_str()) == 0);
        }
        if (matched) {
            if (body[value_start] != '{') return false;
            object = body.substr(value_start, value_end - value_start);
            return true;
        }
        skip_ws(pos);
        if (pos < body.size() && body[pos] == ',') { ++pos; continue; }
        if (pos < body.size() && body[pos] == '}') return false;
    }
    return false;
}

bool json_raw_member(const std::string& object, const char* key, std::string& value) {
    auto needle = std::string("\"") + key + "\":";
    auto pos = object.find(needle);
    if (pos == std::string::npos) return false;
    pos += needle.size();
    while (pos < object.size() && (object[pos] == ' ' || object[pos] == '\t' || object[pos] == '\r' || object[pos] == '\n')) ++pos;
    if (pos >= object.size()) return false;
    if (object[pos] == '"') {
        auto start = pos + 1;
        ++pos;
        while (pos < object.size() && object[pos] != '"') { if (object[pos] == '\\') ++pos; ++pos; }
        if (pos >= object.size()) return false;
        return json_unescape(object.substr(start, pos - start), value);
    }
    auto start = pos;
    while (pos < object.size() && object[pos] != ',' && object[pos] != '}' && object[pos] != ' ' && object[pos] != '\r' && object[pos] != '\n' && object[pos] != '\t') ++pos;
    if (pos == start) return false;
    value = object.substr(start, pos - start);
    return true;
}

std::wstring read_reg_string(HKEY root, const std::wstring& key, const wchar_t* name) {
    DWORD bytes = 0;
    if (RegGetValueW(root, key.c_str(), name, RRF_RT_REG_SZ, nullptr, nullptr, &bytes) != ERROR_SUCCESS || bytes > 65536 || bytes < sizeof(wchar_t)) return {};
    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1);
    if (RegGetValueW(root, key.c_str(), name, RRF_RT_REG_SZ, nullptr, buffer.data(), &bytes) != ERROR_SUCCESS) return {};
    return std::wstring(buffer.data());
}

bool read_reg_dword(HKEY root, const std::wstring& key, const wchar_t* name, DWORD& out) {
    DWORD bytes = sizeof(out);
    if (RegGetValueW(root, key.c_str(), name, RRF_RT_REG_DWORD, nullptr, &out, &bytes) != ERROR_SUCCESS) return false;
    return true;
}

bool read_file_bytes(const std::wstring& path, DWORD cap, std::string& out) {
    WinHandle handle(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!handle) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.value, &size) || size.QuadPart < 0 || static_cast<uint64_t>(size.QuadPart) > cap) return false;
    out.resize(static_cast<size_t>(size.QuadPart));
    DWORD read = 0, total = 0;
    while (total < out.size()) {
        if (!ReadFile(handle.value, out.data() + total, static_cast<DWORD>(out.size() - total), &read, nullptr) || !read) return false;
        total += read;
    }
    return true;
}

std::wstring profile_key(const std::wstring& profile) {
    if (profile.empty() || profile == L"default") return kBaseSettings;
    bool valid = profile.size() <= 64;
    for (auto c : profile) if (!((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-')) valid = false;
    if (!valid) return {};
    return std::wstring(kBaseSettings) + L"\\Profiles\\" + profile;
}

struct ProfileInfo {
    std::wstring key;
    std::wstring profile;
    std::wstring root;
    std::wstring state;
    bool wps = false;
};

std::vector<ProfileInfo> profiles() {
    std::vector<ProfileInfo> result;
    auto load = [&](const std::wstring& key, const std::wstring& profile) {
        auto root = normalize_path(read_reg_string(HKEY_CURRENT_USER, key, L"Root"));
        if (root.empty()) root = normalize_path(read_reg_string(HKEY_CURRENT_USER, key, L"ShellRoot"));
        if (root.empty()) root = normalize_path(read_reg_string(HKEY_CURRENT_USER, key, L"RegisteredRoot"));
        auto state = normalize_path(read_reg_string(HKEY_CURRENT_USER, key, L"State"));
        if (state.empty()) state = normalize_path(read_reg_string(HKEY_CURRENT_USER, key, L"RegisteredState"));
        auto mode = read_reg_string(HKEY_CURRENT_USER, key, L"Mode");
        if (root.empty() && state.empty()) return;
        result.push_back(ProfileInfo{key, profile, root, state, mode == L"3"});
    };
    load(kBaseSettings, L"default");
    RegKeyHandle profiles_key;
    auto profiles_path = std::wstring(kBaseSettings) + L"\\Profiles";
    if (RegOpenKeyExW(HKEY_CURRENT_USER, profiles_path.c_str(), 0, KEY_READ, &profiles_key.value) == ERROR_SUCCESS) {
        for (DWORD i = 0; i < 1024; ++i) {
            wchar_t name[256]{};
            DWORD length = 256;
            if (RegEnumKeyExW(profiles_key.value, i, name, &length, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            std::wstring profile(name, length);
            if (profile.empty() || profile.size() > 64) continue;
            auto key = profile_key(profile);
            if (!key.empty()) load(key, profile);
        }
    }
    return result;
}

bool registered_root_match(const std::wstring& path, ProfileInfo* matched = nullptr) {
    for (auto& p : profiles()) {
        if (!p.root.empty() && under_root(path, p.root)) {
            if (matched) *matched = p;
            return true;
        }
    }
    return false;
}

bool process_alive(DWORD pid) {
    if (pid == 0) return true;
    WinHandle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid));
    if (!process) return false;
    DWORD code = 0;
    return GetExitCodeProcess(process.value, &code) && code == STILL_ACTIVE;
}

bool decrypt_cloud_token(const std::wstring& profile, std::wstring& token) {
    auto key = profile_key(profile);
    if (key.empty()) return false;
    DWORD bytes = 0;
    if (RegGetValueW(HKEY_CURRENT_USER, key.c_str(), kTokenValue, RRF_RT_REG_BINARY, nullptr, nullptr, &bytes) != ERROR_SUCCESS || bytes == 0 || bytes > 131072) return false;
    std::vector<BYTE> encrypted(bytes);
    if (RegGetValueW(HKEY_CURRENT_USER, key.c_str(), kTokenValue, RRF_RT_REG_BINARY, nullptr, encrypted.data(), &bytes) != ERROR_SUCCESS) return false;
    DATA_BLOB input{static_cast<DWORD>(encrypted.size()), encrypted.data()};
    LocalBlobWipe plain;
    if (!CryptUnprotectData(&input, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &plain.blob)) return false;
    std::wstring out(reinterpret_cast<const wchar_t*>(plain.blob.pbData), plain.blob.cbData / sizeof(wchar_t));
    WStringWipe out_wipe(out);
    bool valid = out.size() >= 16 && out.size() <= 4096;
    for (auto c : out) if (c < 0x21 || c > 0x7e) valid = false;
    if (!valid) return false;
    token = std::move(out);
    out.clear();
    return true;
}

constexpr std::wstring_view kMediaPipePrefix = L"\\\\.\\pipe\\cloudsync-media-";

bool valid_media_pipe_name(const std::wstring& name) {
    if (name.size() <= kMediaPipePrefix.size() ||
        name.compare(0, kMediaPipePrefix.size(), kMediaPipePrefix) != 0) {
        return false;
    }
    const size_t suffix_len = name.size() - kMediaPipePrefix.size();
    if (suffix_len == 0 || suffix_len > 128) return false;
    for (size_t i = kMediaPipePrefix.size(); i < name.size(); ++i) {
        const wchar_t c = name[i];
        const bool ok = (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') ||
                        (c >= L'0' && c <= L'9') || c == L'-' || c == L'_';
        if (!ok) return false;
    }
    return true;
}

struct CloudEndpoint {
    unsigned short port = 0;
    DWORD pid = 0;
    std::wstring pipe;
    std::wstring root;
    std::wstring profile;
    std::wstring token;
    CloudEndpoint() = default;
    ~CloudEndpoint() { wipe_token(); }
    CloudEndpoint(const CloudEndpoint&) = delete;
    CloudEndpoint& operator=(const CloudEndpoint&) = delete;
    CloudEndpoint(CloudEndpoint&& other) noexcept
        : port(other.port), pid(other.pid), pipe(std::move(other.pipe)),
          root(std::move(other.root)), profile(std::move(other.profile)),
          token(std::move(other.token)) {
        other.port = 0;
        other.pid = 0;
        other.pipe.clear();
        other.token.clear();
    }
    CloudEndpoint& operator=(CloudEndpoint&& other) noexcept {
        if (this != &other) {
            wipe_token();
            port = other.port;
            pid = other.pid;
            pipe = std::move(other.pipe);
            root = std::move(other.root);
            profile = std::move(other.profile);
            token = std::move(other.token);
            other.port = 0;
            other.pid = 0;
            other.pipe.clear();
            other.token.clear();
        }
        return *this;
    }
    void wipe_token() noexcept {
        if (!token.empty()) {
            SecureZeroMemory(token.data(), token.size() * sizeof(wchar_t));
            token.clear();
        }
    }
};

bool parse_endpoint(const std::string& body, CloudEndpoint& endpoint) {
    uint64_t port = 0, pid = 0;
    const bool has_port = json_unsigned_field(body, "port", port);
    if (has_port && (port < 1 || port > 65535)) return false;
    std::wstring pipe;
    if (body.find("\"pipe\"") != std::string::npos) {
        if (!json_string_field(body, "pipe", pipe) || !valid_media_pipe_name(pipe)) return false;
        endpoint.pipe = std::move(pipe);
    }
    if (endpoint.pipe.empty() && !has_port) return false;
    if (!json_string_field(body, "root", endpoint.root)) return false;
    endpoint.root = normalize_path(endpoint.root);
    if (endpoint.root.empty()) return false;
    if (!json_string_field(body, "profile", endpoint.profile)) endpoint.profile = L"default";
    if (endpoint.profile.empty()) endpoint.profile = L"default";
    if (profile_key(endpoint.profile).empty()) return false;
    if (json_unsigned_field(body, "pid", pid)) endpoint.pid = static_cast<DWORD>(pid);
    if (!endpoint.pipe.empty() && endpoint.pid == 0) return false;
    endpoint.port = has_port ? static_cast<unsigned short>(port) : 0;
    return true;
}

// Find the live cloud-media endpoint whose root contains `path`. If multiple
// profiles are registered, the most specific root wins.
bool find_endpoint(const std::wstring& path, CloudEndpoint& out) {
    bool found = false;
    size_t best = 0;
    for (auto& p : profiles()) {
        if (p.state.empty()) continue;
        auto file = p.state + L"\\" + kEndpointFile;
        std::string body;
        if (!read_file_bytes(file, kMaxEndpointBytes, body)) continue;
        CloudEndpoint candidate;
        if (!parse_endpoint(body, candidate)) continue;
        if (candidate.root.empty() && !p.root.empty()) candidate.root = p.root;
        if (candidate.root.empty() || !under_root(path, candidate.root)) continue;
        // The endpoint must belong to the profile under whose state directory
        // it was published (guards against a moved/copied state folder).
        if (!p.profile.empty() && candidate.profile != p.profile) continue;
        if (!process_alive(candidate.pid)) continue;
        if (!decrypt_cloud_token(candidate.profile, candidate.token)) continue;
        if (!found || candidate.root.size() > best) { out = std::move(candidate); best = out.root.size(); found = true; }
    }
    return found;
}

std::wstring ext_key(const std::wstring& path) {
    auto dot = path.rfind(L'.');
    if (dot == std::wstring::npos) return {};
    auto slash = path.rfind(L'\\');
    if (slash != std::wstring::npos && dot < slash) return {};
    return lower_copy(path.substr(dot));
}

bool is_image_ext(const std::wstring& ext) {
    static const wchar_t* const exts[] = {L".jpg", L".jpeg", L".jpe", L".jfif", L".png", L".webp", L".bmp", L".gif", L".tif", L".tiff", L".heic", L".heif"};
    for (auto e : exts) if (ext == e) return true;
    return false;
}

struct HttpResponse {
    DWORD status = 0;
    bool complete = false;
    std::string body;
    std::wstring contentType;
    bool contentTypeAbsent = false;
    std::wstring source;
    std::wstring error;
};

HttpResponse http_get(unsigned short port, const std::wstring& path_and_query, const std::wstring& token, size_t max_bytes) {
    HttpResponse out;
    WinHttpHandle session(WinHttpOpen(L"CloudSyncThumbnail/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
    if (!session) { out.error = L"winhttp open"; return out; }
    // Fast loopback resolve/connect timeouts avoid stalling Explorer's thumbnail
    // thread pool when the local Desktop server is absent or overloaded, while
    // keeping a 4s receive budget for remote WPS cloud preview fetches.
    WinHttpSetTimeouts(session.value, 500, 800, 2000, 4000);
    WinHttpHandle connection(WinHttpConnect(session.value, L"127.0.0.1", port, 0));
    if (!connection) { out.error = L"connect"; return out; }
    WinHttpHandle request(WinHttpOpenRequest(connection.value, L"GET", path_and_query.c_str(), nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0));
    if (!request) { out.error = L"request"; return out; }
    // The endpoint is a profile-bound local authenticated service. Never
    // follow a redirect to another path/origin with its authorization header.
    DWORD redirect_policy=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if(!WinHttpSetOption(request.value,WINHTTP_OPTION_REDIRECT_POLICY,&redirect_policy,sizeof(redirect_policy))){
        out.error=L"redirect policy";return out;
    }
    std::wstring headers = L"Authorization: Bearer " + token + L"\r\nAccept: application/json, image/*\r\nCache-Control: no-store\r\n";
    WStringWipe headers_wipe(headers);
    if (!WinHttpSendRequest(request.value, headers.c_str(), static_cast<DWORD>(headers.size()), WINHTTP_NO_REQUEST_DATA, 0, 0, 0) || !WinHttpReceiveResponse(request.value, nullptr)) {
        out.error = L"send"; return out;
    }
    DWORD status = 0, status_size = sizeof(status);
    if (!WinHttpQueryHeaders(request.value, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &status, &status_size, WINHTTP_NO_HEADER_INDEX)) {
        out.error = L"status"; return out;
    }
    out.status = status;
    // A 200 status is only the start of the response. A failed or oversized
    // body read can leave a syntactically valid prefix in out.body; callers
    // must never parse/decode that prefix as a complete authenticated reply.
    std::optional<size_t> declared;
    wchar_t length_text[32]{};
    DWORD length_size=sizeof(length_text), length_index=0;
    if(WinHttpQueryHeaders(request.value,WINHTTP_QUERY_CONTENT_LENGTH,WINHTTP_HEADER_NAME_BY_INDEX,length_text,&length_size,&length_index)){
        size_t n=0;bool valid=length_size<sizeof(length_text)&&length_text[0]!=L'\0'&&length_text[31]==L'\0';
        for(const wchar_t* c=length_text;valid&&*c;++c){
            if(*c<L'0'||*c>L'9'){valid=false;break;}
            size_t digit=static_cast<size_t>(*c-L'0');
            if(digit>max_bytes||n>(max_bytes-digit)/10){valid=false;break;}
            n=n*10+digit;
        }
        if(!valid){out.error=L"invalid content length";return out;}
        wchar_t duplicate[32]{};DWORD duplicate_size=sizeof(duplicate);
        if(WinHttpQueryHeaders(request.value,WINHTTP_QUERY_CONTENT_LENGTH,WINHTTP_HEADER_NAME_BY_INDEX,duplicate,&duplicate_size,&length_index)||GetLastError()!=ERROR_WINHTTP_HEADER_NOT_FOUND){
            out.error=L"duplicate content length";return out;
        }
        declared=n;
    }else if(GetLastError()!=ERROR_WINHTTP_HEADER_NOT_FOUND){out.error=L"content length";return out;}
    auto read_header = [&](const wchar_t* name, std::wstring& target, bool* absent = nullptr) {
        DWORD size = 0;
        if (WinHttpQueryHeaders(request.value, WINHTTP_QUERY_CUSTOM, name, nullptr, &size, WINHTTP_NO_HEADER_INDEX)) return;
        const auto error = GetLastError();
        if (absent) *absent = error == ERROR_WINHTTP_HEADER_NOT_FOUND;
        if (error != ERROR_INSUFFICIENT_BUFFER || !size || size > 8192) return;
        std::wstring value(size / sizeof(wchar_t) + 1, L'\0');
        if (WinHttpQueryHeaders(request.value, WINHTTP_QUERY_CUSTOM, name, value.data(), &size, WINHTTP_NO_HEADER_INDEX)) {
            while (!value.empty() && value.back() == L'\0') value.pop_back();
            target = value;
        }
    };
    read_header(L"Content-Type", out.contentType, &out.contentTypeAbsent);
    read_header(L"x-cloudsync-thumbnail-source", out.source);
    if (declared && *declared > 0) {
        out.body.reserve(*declared);
    }
    // ReadData's successful zero-byte read is the EOF indicator, unlike
    // QueryDataAvailable. Reuse one heap-backed bounded buffer (keeping
    // Explorer worker thread stacks small), and allow one extra byte at the
    // cap to detect an oversized chunked/lengthless response.
    std::vector<char> chunk(64u * 1024u);
    for (;;) {
        const size_t remaining=max_bytes-out.body.size();
        DWORD requested=static_cast<DWORD>(remaining>=chunk.size()?chunk.size():remaining+1);
        DWORD read=0;
        if(!WinHttpReadData(request.value,chunk.data(),requested,&read)){out.error=L"read-data";return out;}
        if(!read)break;
        if(read>requested||read>remaining){out.error=L"too large";return out;}
        out.body.append(chunk.data(),read);
        if(declared&&out.body.size()>*declared){out.error=L"content length exceeded";return out;}
    }
    if(declared&&out.body.size()!=*declared){out.error=L"content length mismatch";return out;}
    out.complete=true; // WinHTTP clean EOF; chunked/no-length responses remain supported.
    return out;
}

bool pipe_write_all(HANDLE pipe, HANDLE event, const char* data, size_t len, ULONGLONG deadline) {
    size_t sent = 0;
    while (sent < len) {
        if (!ResetEvent(event)) return false;
        OVERLAPPED ov{};
        ov.hEvent = event;
        const DWORD to_write = static_cast<DWORD>(std::min<size_t>(len - sent, 65536u));
        DWORD written = 0;
        if (!WriteFile(pipe, data + sent, to_write, &written, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) return false;
            const ULONGLONG now = GetTickCount64();
            if (now >= deadline) {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &written, TRUE);
                return false;
            }
            const DWORD wait_ms = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 4000u));
            if (WaitForSingleObject(event, wait_ms) != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                GetOverlappedResult(pipe, &ov, &written, TRUE);
                return false;
            }
            if (!GetOverlappedResult(pipe, &ov, &written, FALSE)) return false;
        }
        if (written == 0) return false;
        sent += written;
    }
    return true;
}

bool pipe_read_some(HANDLE pipe, HANDLE event, char* buf, DWORD cap, DWORD& out_read, bool& out_eof, ULONGLONG deadline) {
    out_read = 0;
    out_eof = false;
    if (!ResetEvent(event)) return false;
    OVERLAPPED ov{};
    ov.hEvent = event;
    if (!ReadFile(pipe, buf, cap, &out_read, &ov)) {
        const DWORD err = GetLastError();
        if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED) {
            out_eof = true;
            return true;
        }
        if (err != ERROR_IO_PENDING) return false;
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            CancelIoEx(pipe, &ov);
            GetOverlappedResult(pipe, &ov, &out_read, TRUE);
            return false;
        }
        const DWORD wait_ms = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 4000u));
        if (WaitForSingleObject(event, wait_ms) != WAIT_OBJECT_0) {
            CancelIoEx(pipe, &ov);
            GetOverlappedResult(pipe, &ov, &out_read, TRUE);
            return false;
        }
        if (!GetOverlappedResult(pipe, &ov, &out_read, FALSE)) {
            const DWORD ov_err = GetLastError();
            if (ov_err == ERROR_BROKEN_PIPE || ov_err == ERROR_PIPE_NOT_CONNECTED) {
                out_eof = true;
                return true;
            }
            return false;
        }
    }
    if (out_read == 0) out_eof = true;
    return true;
}

struct PipeStream {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    HANDLE event = nullptr;
    ULONGLONG deadline = 0;
    std::string buf;
    size_t pos = 0;
    bool eof = false;

    void compact() {
        if (pos > 0 && (pos == buf.size() || pos >= 65536u)) {
            buf.erase(0, pos);
            pos = 0;
        }
    }
    size_t available() const noexcept { return buf.size() - pos; }
    bool fill() {
        if (eof) return true;
        compact();
        char tmp[16384];
        DWORD got = 0;
        if (!pipe_read_some(pipe, event, tmp, static_cast<DWORD>(sizeof(tmp)), got, eof, deadline)) return false;
        if (got > 0) buf.append(tmp, got);
        return true;
    }
    bool read_line(std::string& line, size_t max_len) {
        line.clear();
        for (;;) {
            const size_t avail = available();
            const char* data = buf.data() + pos;
            for (size_t i = 0; i + 1 < avail; ++i) {
                if (data[i] == '\r' && data[i + 1] == '\n') {
                    if (i > max_len) return false;
                    line.assign(data, i);
                    pos += i + 2;
                    return true;
                }
            }
            if (avail > max_len + 1) return false;
            if (eof) return false;
            if (!fill()) return false;
        }
    }
    bool read_exact(size_t n, std::string& dst) {
        while (n > 0) {
            if (available() == 0) {
                if (eof || !fill()) return false;
                if (available() == 0) return false;
            }
            const size_t take = std::min(n, available());
            dst.append(buf.data() + pos, take);
            pos += take;
            n -= take;
        }
        return true;
    }
    bool consume_crlf() {
        while (available() < 2) {
            if (eof || !fill()) return false;
            if (eof && available() < 2) return false;
        }
        if (buf[pos] != '\r' || buf[pos + 1] != '\n') return false;
        pos += 2;
        return true;
    }
};

std::string trim_ows(std::string_view sv) {
    size_t start = 0;
    while (start < sv.size() && (sv[start] == ' ' || sv[start] == '\t')) ++start;
    size_t end = sv.size();
    while (end > start && (sv[end - 1] == ' ' || sv[end - 1] == '\t')) --end;
    return std::string(sv.substr(start, end - start));
}

bool ascii_iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        unsigned char ca = static_cast<unsigned char>(a[i]);
        unsigned char cb = static_cast<unsigned char>(b[i]);
        if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
        if (ca != cb) return false;
    }
    return true;
}

HttpResponse http_get_pipe(const std::wstring& pipe_name, DWORD expected_pid, const std::wstring& path_and_query, const std::wstring& token, size_t max_bytes) {
    HttpResponse out;
    if (!valid_media_pipe_name(pipe_name)) { out.error = L"invalid pipe"; return out; }
    if (expected_pid == 0 || !process_alive(expected_pid)) { out.error = L"dead pid"; return out; }

    const std::string path_utf8 = wide_to_utf8(path_and_query);
    if (path_utf8.empty() || path_utf8[0] != '/') { out.error = L"invalid path"; return out; }
    for (unsigned char c : path_utf8) {
        if (c <= 0x20 || c == 0x7f) { out.error = L"invalid path"; return out; }
    }
    std::string token_utf8 = wide_to_utf8(token);
    StringWipe token_wipe(token_utf8);
    if (token_utf8.empty()) { out.error = L"invalid token"; return out; }

    const ULONGLONG deadline = GetTickCount64() + 4000u;
    WinHandle pipe;
    for (;;) {
        pipe.value = CreateFileW(
            pipe_name.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            nullptr,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            nullptr);
        if (pipe) break;
        const DWORD err = GetLastError();
        if (err != ERROR_PIPE_BUSY) {
            out.error = L"pipe open";
            return out;
        }
        const ULONGLONG now = GetTickCount64();
        if (now >= deadline) {
            out.error = L"pipe busy timeout";
            return out;
        }
        const DWORD wait_ms = static_cast<DWORD>(std::min<ULONGLONG>(deadline - now, 250u));
        WaitNamedPipeW(pipe_name.c_str(), wait_ms ? wait_ms : 1u);
    }

    // Fail closed if the pipe server process does not match the authenticated
    // endpoint PID or is no longer alive.
    ULONG server_pid = 0;
    if (!GetNamedPipeServerProcessId(pipe.value, &server_pid) ||
        server_pid == 0 ||
        server_pid != expected_pid ||
        !process_alive(server_pid)) {
        out.error = L"pipe pid mismatch";
        return out;
    }

    WinHandle io_event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!io_event) { out.error = L"pipe event"; return out; }

    std::string request;
    StringWipe request_wipe(request);
    request.reserve(256u + path_utf8.size() + token_utf8.size());
    request += "GET ";
    request += path_utf8;
    request += " HTTP/1.1\r\n"
               "Host: localhost\r\n"
               "User-Agent: CloudSyncThumbnail/1.0\r\n"
               "Authorization: Bearer ";
    request += token_utf8;
    request += "\r\n"
               "Accept: application/json, image/*\r\n"
               "Cache-Control: no-store\r\n"
               "Connection: close\r\n\r\n";

    if (!pipe_write_all(pipe.value, io_event.value, request.data(), request.size(), deadline)) {
        out.error = L"pipe send";
        return out;
    }

    PipeStream stream{pipe.value, io_event.value, deadline};
    std::string status_line;
    if (!stream.read_line(status_line, 4096u)) { out.error = L"status line"; return out; }
    if (status_line.size() < 12 ||
        (status_line.compare(0, 9, "HTTP/1.1 ") != 0 && status_line.compare(0, 9, "HTTP/1.0 ") != 0) ||
        status_line[9] < '0' || status_line[9] > '9' ||
        status_line[10] < '0' || status_line[10] > '9' ||
        status_line[11] < '0' || status_line[11] > '9' ||
        (status_line.size() > 12 && status_line[12] != ' ')) {
        out.error = L"invalid status";
        return out;
    }
    out.status = static_cast<DWORD>((status_line[9] - '0') * 100 + (status_line[10] - '0') * 10 + (status_line[11] - '0'));

    std::optional<size_t> declared;
    bool chunked = false;
    bool saw_content_type = false;
    size_t total_header_bytes = status_line.size();
    for (int header_count = 0;; ++header_count) {
        if (header_count > 128) { out.error = L"too many headers"; return out; }
        std::string line;
        if (!stream.read_line(line, 8192u)) { out.error = L"header line"; return out; }
        if (line.empty()) break;
        total_header_bytes += line.size();
        if (total_header_bytes > 65536u) { out.error = L"headers too large"; return out; }
        const size_t colon = line.find(':');
        if (colon == std::string::npos || colon == 0) { out.error = L"malformed header"; return out; }
        const std::string_view name(line.data(), colon);
        const std::string value = trim_ows(std::string_view(line.data() + colon + 1, line.size() - colon - 1));
        if (ascii_iequals(name, "Content-Length")) {
            if (declared.has_value()) { out.error = L"duplicate content length"; return out; }
            if (value.empty()) { out.error = L"invalid content length"; return out; }
            size_t n = 0;
            for (char c : value) {
                if (c < '0' || c > '9') { out.error = L"invalid content length"; return out; }
                const size_t digit = static_cast<size_t>(c - '0');
                if (digit > max_bytes || n > (max_bytes - digit) / 10) {
                    out.error = L"invalid content length";
                    return out;
                }
                n = n * 10 + digit;
            }
            declared = n;
        } else if (ascii_iequals(name, "Transfer-Encoding")) {
            if (chunked || !ascii_iequals(value, "chunked")) {
                out.error = L"unsupported transfer encoding";
                return out;
            }
            chunked = true;
        } else if (ascii_iequals(name, "Content-Type")) {
            saw_content_type = true;
            out.contentType = narrow_to_wide(value);
        } else if (ascii_iequals(name, "x-cloudsync-thumbnail-source")) {
            out.source = narrow_to_wide(value);
        }
    }
    if (chunked && declared.has_value()) { out.error = L"conflicting framing"; return out; }
    out.contentTypeAbsent = !saw_content_type;

    if (chunked) {
        for (;;) {
            std::string size_line;
            if (!stream.read_line(size_line, 256u)) { out.error = L"chunk header"; return out; }
            const size_t semi = size_line.find(';');
            std::string_view hex_part(size_line.data(), semi == std::string::npos ? size_line.size() : semi);
            while (!hex_part.empty() && (hex_part.back() == ' ' || hex_part.back() == '\t')) hex_part.remove_suffix(1);
            if (hex_part.empty() || hex_part.size() > 16) { out.error = L"invalid chunk size"; return out; }
            size_t chunk_size = 0;
            for (char c : hex_part) {
                size_t digit = 0;
                if (c >= '0' && c <= '9') digit = static_cast<size_t>(c - '0');
                else if (c >= 'a' && c <= 'f') digit = static_cast<size_t>(c - 'a' + 10);
                else if (c >= 'A' && c <= 'F') digit = static_cast<size_t>(c - 'A' + 10);
                else { out.error = L"invalid chunk size"; return out; }
                if (chunk_size > (max_bytes - digit) / 16) { out.error = L"too large"; return out; }
                chunk_size = chunk_size * 16 + digit;
            }
            if (chunk_size == 0) {
                size_t trailer_bytes = 0;
                for (int t = 0;; ++t) {
                    if (t > 64) { out.error = L"too many trailers"; return out; }
                    std::string trailer;
                    if (!stream.read_line(trailer, 4096u)) { out.error = L"truncated chunked trailer"; return out; }
                    if (trailer.empty()) break;
                    trailer_bytes += trailer.size();
                    if (trailer_bytes > 16384u) { out.error = L"trailers too large"; return out; }
                }
                out.complete = true;
                return out;
            }
            if (chunk_size > max_bytes || out.body.size() > max_bytes - chunk_size) {
                out.error = L"too large";
                return out;
            }
            if (!stream.read_exact(chunk_size, out.body)) { out.error = L"truncated chunk"; return out; }
            if (!stream.consume_crlf()) { out.error = L"chunk crlf"; return out; }
        }
    }

    if (declared.has_value()) {
        if (*declared > 0) out.body.reserve(*declared);
        if (!stream.read_exact(*declared, out.body)) { out.error = L"content length mismatch"; return out; }
        out.complete = true;
        return out;
    }

    for (;;) {
        const size_t avail = stream.available();
        if (avail > 0) {
            if (avail > max_bytes || out.body.size() > max_bytes - avail) {
                out.error = L"too large";
                return out;
            }
            out.body.append(stream.buf.data() + stream.pos, avail);
            stream.pos += avail;
        }
        if (stream.eof) break;
        if (!stream.fill()) { out.error = L"pipe read"; return out; }
    }
    out.complete = true;
    return out;
}

HttpResponse endpoint_http_get(const CloudEndpoint& endpoint, const std::wstring& path_and_query, size_t max_bytes) {
    if (!endpoint.pipe.empty()) {
        return http_get_pipe(endpoint.pipe, endpoint.pid, path_and_query, endpoint.token, max_bytes);
    }
    return http_get(endpoint.port, path_and_query, endpoint.token, max_bytes);
}

// ---- WIC decoding ---------------------------------------------------------
HRESULT source_to_hbitmap(IWICImagingFactory* factory, IWICBitmapSource* source, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha) {
    if (!factory || !source || !out_bitmap || !out_alpha) return E_POINTER;
    UINT width = 0, height = 0;
    HRESULT hr = source->GetSize(&width, &height);
    if (FAILED(hr) || !width || !height || width > 16384 || height > 16384) return FAILED(hr) ? hr : E_FAIL;
    double scale = std::min(1.0, static_cast<double>(cx) / static_cast<double>(std::max(width, height)));
    UINT target_w = std::max(1u, static_cast<UINT>(std::lround(width * scale)));
    UINT target_h = std::max(1u, static_cast<UINT>(std::lround(height * scale)));

    ComPtr<IWICBitmapSource> scaled;
    if (target_w != width || target_h != height) {
        ComPtr<IWICBitmapScaler> scaler;
        hr = factory->CreateBitmapScaler(&scaler);
        if (FAILED(hr)) return hr;
        hr = scaler->Initialize(source, target_w, target_h, WICBitmapInterpolationModeHighQualityCubic);
        if (FAILED(hr)) return hr;
        scaled = scaler;
    } else {
        scaled = source;
    }
    ComPtr<IWICFormatConverter> converter;
    hr = factory->CreateFormatConverter(&converter);
    if (FAILED(hr)) return hr;
    hr = converter->Initialize(scaled.Get(), GUID_WICPixelFormat32bppPBGRA, WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom);
    if (FAILED(hr)) return hr;
    const auto stride = target_w * 4u;
    const uint64_t byte_count = static_cast<uint64_t>(stride) * target_h;
    if (byte_count > 64u * 1024u * 1024u) return E_OUTOFMEMORY;

    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = static_cast<LONG>(target_w);
    info.bmiHeader.biHeight = -static_cast<LONG>(target_h);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    GdiBitmap bitmap(CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0));
    if (!bitmap.value || !bits) return E_OUTOFMEMORY;
    // Copy directly into the DIBSection buffer (eliminates intermediate vector alloc + memcpy).
    hr = converter->CopyPixels(nullptr, stride, static_cast<UINT>(byte_count), static_cast<BYTE*>(bits));
    if (FAILED(hr)) return hr;

    const auto* px = static_cast<const BYTE*>(bits);
    const bool has_alpha = !cloudsync::shell_thumbnail_dispatch::detail::bgra_opaque(
        px, static_cast<size_t>(byte_count) / 4u);
    *out_bitmap = bitmap.release();
    *out_alpha = has_alpha ? WTSAT_ARGB : WTSAT_RGB;
    return S_OK;
}

HRESULT decode_memory_to_hbitmap(const std::string& bytes, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha) {
    ComPtr<IWICImagingFactory> factory;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return hr;
    ComPtr<IWICStream> stream;
    hr = factory->CreateStream(&stream);
    if (FAILED(hr)) return hr;
    hr = stream->InitializeFromMemory(reinterpret_cast<BYTE*>(const_cast<char*>(bytes.data())), static_cast<DWORD>(bytes.size()));
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapDecoder> decoder;
    hr = factory->CreateDecoderFromStream(stream.Get(), nullptr, WICDecodeMetadataCacheOnLoad, &decoder);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapFrameDecode> frame;
    hr = decoder->GetFrame(0, &frame);
    if (FAILED(hr)) return hr;
    return source_to_hbitmap(factory.Get(), frame.Get(), cx, out_bitmap, out_alpha);
}

HRESULT decode_file_to_hbitmap(const std::wstring& path, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha) {
    ComPtr<IWICImagingFactory> factory;
    HRESULT hr = CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory));
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapDecoder> decoder;
    hr = factory->CreateDecoderFromFilename(path.c_str(), nullptr, GENERIC_READ, WICDecodeMetadataCacheOnLoad, &decoder);
    if (FAILED(hr)) return hr;
    ComPtr<IWICBitmapFrameDecode> frame;
    hr = decoder->GetFrame(0, &frame);
    if (FAILED(hr)) return hr;
    return source_to_hbitmap(factory.Get(), frame.Get(), cx, out_bitmap, out_alpha);
}

// ---- fallback handlers ----------------------------------------------------
bool is_our_clsid(const std::wstring& text) {
    return _wcsicmp(text.c_str(), L"{c41ee697-c171-4b53-bc66-d48830897a50}") == 0;
}

bool clsid_from_string(const std::wstring& text, CLSID& out) {
    return !text.empty() && SUCCEEDED(CLSIDFromString(text.c_str(), &out));
}

// Run one previously registered IThumbnailProvider. The shell was using this
// handler before CloudSync was installed, so non-cloud files keep their normal
// thumbnails.
template<class Allow>
bool try_previous_provider(const CLSID& clsid, const std::wstring& path, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha, Allow allow) {
    if (IsEqualCLSID(clsid, kThumbnailClsid)||!allow()) return false;
    auto run_initialized = [&](IThumbnailProvider* provider) -> bool {
        if(!allow())return false;
        HBITMAP bitmap = nullptr;
        WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
        if (SUCCEEDED(provider->GetThumbnail(cx, &bitmap, &alpha)) && bitmap) {
            *out_bitmap = bitmap;
            *out_alpha = alpha;
            return true;
        }
        if (bitmap) DeleteObject(bitmap);
        return false;
    };
    // Each initialization strategy uses a fresh COM instance so single-init
    // IInitializeWith* handlers are never re-initialized in-place. Once a
    // handler accepts initialization, do not re-run it via fallback init paths.
    {
        ComPtr<IThumbnailProvider> provider;
        ComPtr<IInitializeWithItem> with_item;
        if (SUCCEEDED(CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&provider))) &&
            SUCCEEDED(provider.As(&with_item))) {
            ComPtr<IShellItem> item;
            if (allow() && SUCCEEDED(SHCreateItemFromParsingName(path.c_str(), nullptr, IID_PPV_ARGS(&item))) &&
                allow() && SUCCEEDED(with_item->Initialize(item.Get(), STGM_READ))) {
                return run_initialized(provider.Get());
            }
        }
    }
    {
        ComPtr<IThumbnailProvider> provider;
        ComPtr<IInitializeWithStream> with_stream;
        if (SUCCEEDED(CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&provider))) &&
            SUCCEEDED(provider.As(&with_stream))) {
            ComPtr<IStream> stream;
            if (allow() && SUCCEEDED(SHCreateStreamOnFileEx(path.c_str(), STGM_READ | STGM_SHARE_DENY_WRITE, FILE_ATTRIBUTE_NORMAL, FALSE, nullptr, &stream)) &&
                allow() && SUCCEEDED(with_stream->Initialize(stream.Get(), STGM_READ))) {
                return run_initialized(provider.Get());
            }
        }
    }
    {
        ComPtr<IThumbnailProvider> provider;
        ComPtr<IInitializeWithFile> with_file;
        if (SUCCEEDED(CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&provider))) &&
            SUCCEEDED(provider.As(&with_file))) {
            if (allow() && SUCCEEDED(with_file->Initialize(path.c_str(), STGM_READ))) {
                return run_initialized(provider.Get());
            }
        }
    }
    return false;
}

// Office installs IExtractImage handlers (registered under BB2E617C...) rather
// than IThumbnailProvider handlers. Initialize via IPersistFile::Load (or
// IInitializeWithFile/Item) before GetLocation so handlers never dereference
// an uninitialized path pointer.
template<class Allow>
bool try_extract_image(const std::wstring& clsid_text, const std::wstring& path, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha, Allow allow) {
    CLSID clsid{};
    if (!clsid_from_string(clsid_text, clsid) || IsEqualCLSID(clsid, kThumbnailClsid)||!allow()) return false;
    ComPtr<IExtractImage> extractor;
    if (FAILED(CoCreateInstance(clsid, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&extractor)))) return false;
    bool initialized = false;
    ComPtr<IPersistFile> persist_file;
    if (SUCCEEDED(extractor.As(&persist_file))) {
        if (!allow()) return false;
        if (SUCCEEDED(persist_file->Load(path.c_str(), STGM_READ))) initialized = true;
    }
    if (!initialized) {
        ComPtr<IInitializeWithFile> with_file;
        if (SUCCEEDED(extractor.As(&with_file)) && allow() && SUCCEEDED(with_file->Initialize(path.c_str(), STGM_READ))) {
            initialized = true;
        }
    }
    if (!initialized) {
        ComPtr<IInitializeWithItem> with_item;
        ComPtr<IShellItem> item;
        if (SUCCEEDED(extractor.As(&with_item)) && allow() &&
            SUCCEEDED(SHCreateItemFromParsingName(path.c_str(), nullptr, IID_PPV_ARGS(&item))) &&
            allow() && SUCCEEDED(with_item->Initialize(item.Get(), STGM_READ))) {
            initialized = true;
        }
    }
    if (!initialized) return false;
    SIZE size{static_cast<LONG>(cx), static_cast<LONG>(cx)};
    DWORD priority = 0;
    DWORD flags = IEIFLAG_ASPECT | IEIFLAG_QUALITY;
    std::vector<wchar_t> location(32768, L'\0');
    if(!allow())return false;
    HRESULT hr = extractor->GetLocation(location.data(), static_cast<DWORD>(location.size()), &priority, &size, 32, &flags);
    if (FAILED(hr)) return false;
    for (int attempt = 0; attempt < 8; ++attempt) {
        if(!allow())return false;
        HBITMAP bitmap = nullptr;
        hr = extractor->Extract(&bitmap);
        using cloudsync::shell_thumbnail_dispatch::ExtractAttempt;
        const auto outcome=cloudsync::shell_thumbnail_dispatch::extract_attempt(hr==E_PENDING,SUCCEEDED(hr),bitmap,
            [](HBITMAP discarded){DeleteObject(discarded);});
        if (outcome==ExtractAttempt::retry) { Sleep(60); continue; }
        if (outcome==ExtractAttempt::accepted) {
            *out_bitmap = bitmap;
            *out_alpha = WTSAT_RGB;
            return true;
        }
        break;
    }
    return false;
}

// Metadata-only query: never open data access on an unavailable placeholder.
bool needs_recall(const std::wstring& path,DWORD attributes,cloudsync::shell_thumbnail_dispatch::ResidentWitness* witness=nullptr){
    constexpr DWORD recall=FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS|FILE_ATTRIBUTE_RECALL_ON_OPEN|FILE_ATTRIBUTE_OFFLINE;
    // Metadata handle only; process compatibility can hide reparse/recall
    // attributes. Never invoke a decoder on an unknown or partial cloud file.
    WinHandle h(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,
        OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
    if(!h)return true;
    FILE_ATTRIBUTE_TAG_INFO tag{};
    bool resident=false;
    if(GetFileInformationByHandleEx(h.value,FileAttributeTagInfo,&tag,sizeof(tag))!=FALSE&&
       !(tag.FileAttributes&FILE_ATTRIBUTE_DIRECTORY)){
        if(!(tag.FileAttributes&FILE_ATTRIBUTE_REPARSE_POINT)){
            resident=((attributes|tag.FileAttributes)&recall)==0;
        }else{
            const auto state=CfGetPlaceholderStateFromAttributeTag(tag.FileAttributes,tag.ReparseTag);
            if(state!=CF_PLACEHOLDER_STATE_INVALID&&(state&CF_PLACEHOLDER_STATE_PLACEHOLDER)){
                resident=!(state&(CF_PLACEHOLDER_STATE_PARTIAL|CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK))&&!((attributes|tag.FileAttributes)&recall);
                if(!resident){
                    LARGE_INTEGER length{};
                    std::vector<uint8_t> buf(sizeof(CF_PLACEHOLDER_STANDARD_INFO)+4096);
                    DWORD returned=0;
                    auto* info=reinterpret_cast<CF_PLACEHOLDER_STANDARD_INFO*>(buf.data());
                    if(GetFileSizeEx(h.value,&length)&&length.QuadPart>0&&
                       SUCCEEDED(CfGetPlaceholderInfo(h.value,CF_PLACEHOLDER_INFO_STANDARD,buf.data(),static_cast<DWORD>(buf.size()),&returned))&&
                       info->OnDiskDataSize.QuadPart==length.QuadPart){
                        resident=info->InSyncState==CF_IN_SYNC_STATE_IN_SYNC||
                            (info->ValidatedDataSize.QuadPart>=0&&info->ModifiedDataSize.QuadPart>=0&&
                             info->ValidatedDataSize.QuadPart<=length.QuadPart&&
                             info->ModifiedDataSize.QuadPart==length.QuadPart-info->ValidatedDataSize.QuadPart);
                        if(resident&&(state&CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK)){
                            resident=false;
                            if(info->InSyncState==CF_IN_SYNC_STATE_IN_SYNC&&info->ValidatedDataSize.QuadPart==length.QuadPart&&
                               info->ModifiedDataSize.QuadPart==0){
                                BY_HANDLE_FILE_INFORMATION a{},b{};FILE_ATTRIBUTE_TAG_INFO fresh{};LARGE_INTEGER new_length{};
                                WinHandle h2(CreateFileW(path.c_str(),FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,
                                    OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT|FILE_FLAG_BACKUP_SEMANTICS,nullptr));
                                if(h2){
                                    if(GetFileInformationByHandle(h.value,&a)&&GetFileInformationByHandle(h2.value,&b)&&
                                       a.dwVolumeSerialNumber==b.dwVolumeSerialNumber&&a.nFileIndexHigh==b.nFileIndexHigh&&a.nFileIndexLow==b.nFileIndexLow&&
                                       GetFileSizeEx(h2.value,&new_length)&&new_length.QuadPart==length.QuadPart&&
                                       GetFileInformationByHandleEx(h2.value,FileAttributeTagInfo,&fresh,sizeof(fresh))){
                                        const auto now=CfGetPlaceholderStateFromAttributeTag(fresh.FileAttributes,fresh.ReparseTag);
                                        resident=now!=CF_PLACEHOLDER_STATE_INVALID&&(now&CF_PLACEHOLDER_STATE_PLACEHOLDER)&&!(now&CF_PLACEHOLDER_STATE_PARTIALLY_ON_DISK);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if(resident&&witness){
        BY_HANDLE_FILE_INFORMATION identity{};
        if(!GetFileInformationByHandle(h.value,&identity))resident=false;
        else{
            auto hi_lo=[](DWORD hi,DWORD lo){return (static_cast<std::uint64_t>(hi)<<32)|lo;};
            *witness={identity.dwVolumeSerialNumber,hi_lo(identity.nFileIndexHigh,identity.nFileIndexLow),
                hi_lo(identity.nFileSizeHigh,identity.nFileSizeLow),
                hi_lo(identity.ftLastWriteTime.dwHighDateTime,identity.ftLastWriteTime.dwLowDateTime)};
            if(!witness->file_index)resident=false;
        }
    }
    return !resident;
}
// ---- authenticity & anti-default-icon guards ------------------------------
using cloudsync::shell_thumbnail_dispatch::detail::BgraPixels;
bool read_hbitmap_bgra(HBITMAP bitmap, BgraPixels& out_pixels, UINT& out_w, UINT& out_h) {
    out_pixels.clear();
    out_w = 0;
    out_h = 0;
    if (!bitmap) return false;
    BITMAP info{};
    if (GetObjectW(bitmap, sizeof(info), &info) != sizeof(info) || info.bmWidth <= 0 || info.bmHeight <= 0 ||
        info.bmWidth > 16384 || info.bmHeight > 16384) return false;
    const UINT w = static_cast<UINT>(info.bmWidth);
    const UINT h = static_cast<UINT>(info.bmHeight);
    if (static_cast<uint64_t>(w) * h * 4u > 64u * 1024u * 1024u) return false;
    BITMAPINFO dib{};
    dib.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    dib.bmiHeader.biWidth = static_cast<LONG>(w);
    dib.bmiHeader.biHeight = -static_cast<LONG>(h);
    dib.bmiHeader.biPlanes = 1;
    dib.bmiHeader.biBitCount = 32;
    dib.bmiHeader.biCompression = BI_RGB;
    out_pixels.resize(static_cast<size_t>(w) * h * 4u);
    int lines = 0;
    {
        ScreenDc dc;
        if (!dc) { out_pixels.clear(); return false; }
        lines = GetDIBits(dc.value, bitmap, 0, h, out_pixels.data(), &dib, DIB_RGB_COLORS);
    }
    if (lines != static_cast<int>(h)) { out_pixels.clear(); return false; }
    // Ensure opaque 24/32bpp bitmaps without an alpha channel don't read as
    // alpha==0 everywhere (GDI 32bpp DDBs from legacy IExtractImage/providers
    // sometimes leave the alpha byte 0 on opaque RGB bitmaps).
    bool any_alpha = false;
    bool any_rgb = false;
    for (size_t i = 0; i < out_pixels.size(); i += 4) {
        if (out_pixels[i + 3] != 0) { any_alpha = true; break; }
        if (out_pixels[i] != 0 || out_pixels[i + 1] != 0 || out_pixels[i + 2] != 0) any_rgb = true;
    }
    if (!any_alpha && any_rgb) {
        for (size_t i = 3; i < out_pixels.size(); i += 4) out_pixels[i] = 255;
    }
    out_w = w;
    out_h = h;
    return true;
}

bool render_icon_to_bgra(HICON icon, UINT size, BgraPixels& out_pixels, UINT& out_w, UINT& out_h) {
    out_pixels.clear();
    out_w = 0;
    out_h = 0;
    if (!icon || !size || size > 512) return false;
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = static_cast<LONG>(size);
    info.bmiHeader.biHeight = -static_cast<LONG>(size);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    GdiBitmap dib(CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0));
    if (!dib.value || !bits) return false;
    const size_t total_bytes = static_cast<size_t>(size) * size * 4u;
    std::memset(bits, 0, total_bytes);
    BOOL drawn = FALSE;
    {
        ScreenDc screen;
        if (!screen) return false;
        MemoryDc mem(screen.value);
        if (!mem) return false;
        HGDIOBJ old = SelectObject(mem.value, dib.value);
        if (!old || old == HGDI_ERROR) return false;
        drawn = DrawIconEx(mem.value, 0, 0, icon, static_cast<int>(size), static_cast<int>(size), 0, nullptr, DI_NORMAL);
        SelectObject(mem.value, old);
    }
    if (!drawn) return false;
    out_pixels.assign(static_cast<const BYTE*>(bits), static_cast<const BYTE*>(bits) + total_bytes);
    bool any_alpha = false, any_rgb = false;
    for (size_t i = 0; i < out_pixels.size(); i += 4) {
        if (out_pixels[i + 3] != 0) { any_alpha = true; break; }
        if (out_pixels[i] != 0 || out_pixels[i + 1] != 0 || out_pixels[i + 2] != 0) any_rgb = true;
    }
    if (!any_alpha && any_rgb) {
        for (size_t i = 3; i < out_pixels.size(); i += 4) out_pixels[i] = 255;
    }
    out_w = size;
    out_h = size;
    return true;
}

// Read-only Shell default icon lookup by extension only (SHGFI_USEFILEATTRIBUTES):
// never opens the target file, never triggers hydration, never mutates ProgIDs.
// Cached in-memory by normalized lowercase extension (bounded, TTL-expiring,
// pure byte/grid data only — no GDI/COM handles retained across calls).
struct CachedDefaultIcon {
    BgraPixels pixels;
    cloudsync::shell_thumbnail_dispatch::DefaultIconSignature signature{};
};

std::shared_ptr<const std::vector<CachedDefaultIcon>> capture_default_extension_icons(const std::wstring& ext) {
    auto refs = std::make_shared<std::vector<CachedDefaultIcon>>();
    if (ext.empty()) return refs;
    std::wstring synthetic_name = L"cloudsync_probe" + ext;
    auto add_icon = [&](HICON raw_icon, UINT px) {
        IconHandle owned(raw_icon);
        if (!owned) return;
        CachedDefaultIcon ref;
        UINT w = 0, h = 0;
        if (render_icon_to_bgra(owned.value, px, ref.pixels, w, h) &&
            cloudsync::shell_thumbnail_dispatch::compute_icon_signature(ref.pixels.data(), w, h, ref.signature)) {
            refs->push_back(std::move(ref));
        }
    };
    SHFILEINFOW sfi{};
    if (SHGetFileInfoW(synthetic_name.c_str(), FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                       SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES) && sfi.hIcon) {
        add_icon(sfi.hIcon, 32u);
    }
    SHFILEINFOW idx_info{};
    if (SHGetFileInfoW(synthetic_name.c_str(), FILE_ATTRIBUTE_NORMAL, &idx_info, sizeof(idx_info),
                       SHGFI_SYSICONINDEX | SHGFI_USEFILEATTRIBUTES)) {
        for (int list_kind : {SHIL_EXTRALARGE, SHIL_JUMBO}) {
            ComPtr<IImageList> image_list;
            if (SUCCEEDED(SHGetImageList(list_kind, IID_PPV_ARGS(&image_list))) && image_list) {
                HICON icon = nullptr;
                if (SUCCEEDED(image_list->GetIcon(idx_info.iIcon, ILD_TRANSPARENT, &icon)) && icon) {
                    const UINT icon_px = (list_kind == SHIL_JUMBO) ? 256u : 48u;
                    add_icon(icon, icon_px);
                }
            }
        }
    }
    return refs;
}

std::shared_ptr<const std::vector<CachedDefaultIcon>> get_cached_default_extension_icons(const std::wstring& ext) {
    if (ext.empty()) return std::make_shared<std::vector<CachedDefaultIcon>>();
    constexpr size_t kMaxCachedExtensions = 32u;
    constexpr ULONGLONG kCacheTtlMs = 60000u;
    struct CacheEntry {
        std::wstring ext;
        ULONGLONG populated_ms = 0;
        std::shared_ptr<const std::vector<CachedDefaultIcon>> icons;
    };
    static SRWLOCK cache_lock = SRWLOCK_INIT;
    static std::vector<CacheEntry> cache_entries;

    const ULONGLONG now = GetTickCount64();
    {
        AcquireSRWLockShared(&cache_lock);
        struct UnlockShared { ~UnlockShared() { ReleaseSRWLockShared(&cache_lock); } } guard;
        for (const auto& entry : cache_entries) {
            if (entry.ext == ext && now >= entry.populated_ms && (now - entry.populated_ms) < kCacheTtlMs) {
                return entry.icons;
            }
        }
    }

    auto fresh = capture_default_extension_icons(ext);
    if (!fresh || fresh->empty()) return fresh;

    {
        AcquireSRWLockExclusive(&cache_lock);
        struct UnlockExclusive { ~UnlockExclusive() { ReleaseSRWLockExclusive(&cache_lock); } } guard;
        for (auto& entry : cache_entries) {
            if (entry.ext == ext) {
                entry.populated_ms = now;
                entry.icons = fresh;
                return fresh;
            }
        }
        if (cache_entries.size() >= kMaxCachedExtensions) {
            auto oldest = std::min_element(cache_entries.begin(), cache_entries.end(),
                [](const CacheEntry& a, const CacheEntry& b) { return a.populated_ms < b.populated_ms; });
            if (oldest != cache_entries.end()) {
                *oldest = CacheEntry{ext, now, fresh};
                return fresh;
            }
        }
        cache_entries.push_back(CacheEntry{ext, now, fresh});
    }
    return fresh;
}

const wchar_t* authenticity_label(cloudsync::shell_thumbnail_dispatch::BitmapAuthenticity a) noexcept {
    using cloudsync::shell_thumbnail_dispatch::BitmapAuthenticity;
    switch (a) {
        case BitmapAuthenticity::Authentic: return L"authentic";
        case BitmapAuthenticity::InvalidDimensions: return L"invalid_dimensions";
        case BitmapAuthenticity::UnsupportedMedia: return L"unsupported_media";
        case BitmapAuthenticity::BlankOrTransparent: return L"blank_or_transparent";
        case BitmapAuthenticity::UniformColor: return L"uniform_color";
        case BitmapAuthenticity::MatchesDefaultIcon: return L"matches_default_icon";
    }
    return L"unknown";
}

bool verify_bitmap_authenticity(HBITMAP bitmap, const std::wstring& ext) {
    using namespace cloudsync::shell_thumbnail_dispatch;
    const auto kind = classify_extension(ext);
    if (kind == MediaKind::Unsupported) {
        DIAG_LOG(L"authenticity rejected: unsupported extension " + ext);
        trace(L"authenticity: unsupported extension rejected");
        return false;
    }
    BgraPixels pixels;
    UINT w = 0, h = 0;
    if (!read_hbitmap_bgra(bitmap, pixels, w, h)) {
        DIAG_LOG(L"authenticity rejected: failed to read DIB pixels for " + ext);
        return false;
    }
    CandidateAnalysis analysis{};
    const auto base_result = analyze_bgra_candidate(pixels.data(), w, h, kind, analysis);
    if (base_result != BitmapAuthenticity::Authentic) {
        DIAG_LOG(std::wstring(L"authenticity rejected (") + authenticity_label(base_result) + L") for " + ext);
        trace(L"authenticity: blank/uniform bitmap rejected");
        return false;
    }
    if (kind == MediaKind::Video || kind == MediaKind::Document) {
        const auto icons = get_cached_default_extension_icons(ext);
        if (icons) {
            for (const auto& ref : *icons) {
                const auto cmp = assess_candidate_against_icon(pixels.data(), analysis, ref.signature, ref.pixels.data());
                if (cmp != BitmapAuthenticity::Authentic) {
                    DIAG_LOG(std::wstring(L"authenticity rejected (") + authenticity_label(cmp) + L") for " + ext);
                    trace(L"authenticity: default-icon fallback masquerading as thumbnail rejected");
                    return false;
                }
            }
        }
    }
    return true;
}

// Read-only lookup of a non-CloudSync machine/ProgID thumbnail handler when
// CloudSync's saved Original/Fallback registry cache is empty. Never writes
// any registry key or alters user default file associations.
std::optional<CLSID> discover_readonly_system_provider(const std::wstring& ext) {
    constexpr wchar_t kThumbIface[] = L"{e357fccd-a995-4576-b01f-234630154e96}";
    auto try_key = [&](HKEY root, const std::wstring& subkey) -> std::optional<CLSID> {
        auto text = read_reg_string(root, subkey, L"");
        CLSID clsid{};
        if (clsid_from_string(text, clsid) && !IsEqualCLSID(clsid, kThumbnailClsid)) return clsid;
        return std::nullopt;
    };
    if (auto c = try_key(HKEY_LOCAL_MACHINE, L"Software\\Classes\\" + ext + L"\\ShellEx\\" + kThumbIface)) return c;
    if (auto c = try_key(HKEY_LOCAL_MACHINE, L"Software\\Classes\\SystemFileAssociations\\" + ext + L"\\ShellEx\\" + kThumbIface)) return c;
    auto user_progid = read_reg_string(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\" + ext + L"\\UserChoice", L"ProgId");
    if (!user_progid.empty()) {
        if (auto c = try_key(HKEY_CLASSES_ROOT, user_progid + L"\\ShellEx\\" + kThumbIface)) return c;
    }
    auto ext_progid = read_reg_string(HKEY_CLASSES_ROOT, ext, L"");
    if (!ext_progid.empty() && !same_ci(ext_progid, user_progid)) {
        if (auto c = try_key(HKEY_CLASSES_ROOT, ext_progid + L"\\ShellEx\\" + kThumbIface)) return c;
    }
    auto kind = cloudsync::shell_thumbnail_dispatch::classify_extension(ext);
    if (kind == cloudsync::shell_thumbnail_dispatch::MediaKind::Image) {
        if (auto c = try_key(HKEY_LOCAL_MACHINE, std::wstring(L"Software\\Classes\\SystemFileAssociations\\image\\ShellEx\\") + kThumbIface)) return c;
    } else if (kind == cloudsync::shell_thumbnail_dispatch::MediaKind::Video) {
        if (auto c = try_key(HKEY_LOCAL_MACHINE, std::wstring(L"Software\\Classes\\SystemFileAssociations\\video\\ShellEx\\") + kThumbIface)) return c;
    }
    return std::nullopt;
}

bool try_local_fallback(const std::wstring& path, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha,
                        bool initially_resident, bool strict_cloud_identity=false, bool* changed=nullptr) {
    if (changed) *changed = false;
    auto ext = ext_key(path);
    const auto kind = cloudsync::shell_thumbnail_dispatch::classify_extension(ext);
    if (kind == cloudsync::shell_thumbnail_dispatch::MediaKind::Unsupported) {
        DIAG_LOG(L"local fallback skipped: unsupported extension " + ext);
        return false;
    }
    auto read_clsid = [&](const wchar_t* name) {
        return read_reg_string(HKEY_CURRENT_USER, std::wstring(kThumbSettings) + L"\\" + name, ext.c_str());
    };
    cloudsync::shell_thumbnail_dispatch::LocalAttemptFence fence(initially_resident);
    using cloudsync::shell_thumbnail_dispatch::ResidentWitness;
    std::optional<ResidentWitness> initial;
    auto observe_resident=[&](){
        const DWORD attributes=GetFileAttributesW(path.c_str());
        ResidentWitness current{};
        if(attributes==INVALID_FILE_ATTRIBUTES||(attributes&FILE_ATTRIBUTE_DIRECTORY)||
           needs_recall(path,attributes,strict_cloud_identity?&current:nullptr))return false;
        if(!strict_cloud_identity)return true;
        if(!initial)initial=current;
        return *initial==current;
    };
    auto finish_local=[&](){
        const bool accepted=cloudsync::shell_thumbnail_dispatch::accept_local_bitmap(
            strict_cloud_identity,*out_bitmap,[&]{return fence.still_resident(observe_resident);},
            [](HBITMAP discarded){DeleteObject(discarded);});
        if(!accepted){
            *out_alpha=WTSAT_UNKNOWN;
            if(changed&&fence.blocked())*changed=true;
        }
        return accepted;
    };
    // Built-in WIC decoding avoids readback of a stale cloud thumbnail for
    // common local image formats. Keep the prior provider for other formats.
    if (is_image_ext(ext)) {
        if (fence.attempt(observe_resident,[&](){return SUCCEEDED(decode_file_to_hbitmap(path, cx, out_bitmap, out_alpha)) && *out_bitmap;})) return finish_local();
    }
    auto original = read_clsid(L"Original");
    auto fallback = read_clsid(L"Fallback");
    auto extractor = read_clsid(L"ExtractImage");
    auto saved_clsid=[](const std::wstring& text)->std::optional<CLSID>{
        CLSID clsid{};
        if(!clsid_from_string(text,clsid)||IsEqualCLSID(clsid,kThumbnailClsid))return {};
        return clsid;
    };
    auto original_id = saved_clsid(original);
    auto fallback_id = saved_clsid(fallback);
    if (!original_id && !fallback_id && initially_resident) {
        fallback_id = discover_readonly_system_provider(ext);
    }
    auto allow=[&](){return fence.allow(observe_resident);};
    auto attempt=[&](const CLSID& clsid){
        HBITMAP candidate = nullptr;
        WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
        if (!try_previous_provider(clsid, path, cx, &candidate, &alpha, allow) || !candidate) return false;
        if (!verify_bitmap_authenticity(candidate, ext)) {
            DeleteObject(candidate);
            return false;
        }
        *out_bitmap = candidate;
        *out_alpha = alpha;
        return true;
    };
    auto same=[](const CLSID& a,const CLSID& b){return IsEqualCLSID(a,b)!=FALSE;};
    auto resident=[&](){return fence.still_resident(observe_resident);};
    if(cloudsync::shell_thumbnail_dispatch::try_saved_handlers(original_id,fallback_id,attempt,same,resident))return finish_local();
    if (extractor.empty() && initially_resident && allow()) {
        extractor = read_reg_string(HKEY_CLASSES_ROOT, ext + L"\\ShellEx\\{BB2E617C-0920-11d1-9A0B-00C04FC2D6C1}", L"");
    }
    if (!extractor.empty()) {
        CLSID ext_clsid{};
        const bool same_as_tried = clsid_from_string(extractor, ext_clsid) &&
            ((original_id && IsEqualCLSID(ext_clsid, *original_id)) ||
             (fallback_id && IsEqualCLSID(ext_clsid, *fallback_id)));
        if (!same_as_tried) {
            HBITMAP candidate = nullptr;
            WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            if (try_extract_image(extractor, path, cx, &candidate, &alpha, allow) && candidate) {
                if (verify_bitmap_authenticity(candidate, ext)) {
                    *out_bitmap = candidate;
                    *out_alpha = alpha;
                    return finish_local();
                }
                DeleteObject(candidate);
            }
        }
    }
    // Known drift must not fall through to a stale cloud thumbnail.
    if(strict_cloud_identity&&!fence.still_resident(observe_resident)&&changed)*changed=true;
    return false;
}

// ---- cloud thumbnail path -------------------------------------------------
bool fetch_cloud_thumbnail(CloudEndpoint& endpoint, const std::wstring& path, UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha) {
    auto relative = relative_to_root(path, endpoint.root);
    if (relative.empty()) return false;
    const auto encoded_path = narrow_to_wide(url_encode(wide_to_utf8(relative)));
    auto version = endpoint_http_get(endpoint, L"/v1/thumbnail/version?path=" + encoded_path, 256);
    std::string hash, modified, size;
    if (version.complete && version.status == 200 &&
        version.contentType == L"application/vnd.cloudsync.thumbnail-version.v1") {
        // Strict bounded wire format: exactly three LF-terminated fields.
        const auto first = version.body.find('\n');
        const auto second = first == std::string::npos ? first : version.body.find('\n', first + 1);
        if (first != 64 || second == std::string::npos ||
            version.body.find('\n', second + 1) != version.body.size() - 1) return false;
        hash = version.body.substr(0, first);
        modified = version.body.substr(first + 1, second - first - 1);
        size = version.body.substr(second + 1, version.body.size() - second - 2);
        const auto valid_u64 = [](const std::string& n) {
            return !n.empty() && n.size() <= 20 && (n.size() == 1 || n[0] != '0') &&
                (n.size() < 20 || n <= "18446744073709551615");
        };
        if (!valid_u64(modified) || !valid_u64(size)) return false;
    } else if (version.complete && version.status == 404 &&
        version.body.empty() && version.contentTypeAbsent && version.contentType.empty()) {
        // The old CloudSync router's unmatched route is an empty 404 without
        // a media type. New route results never use this shape. Other errors,
        // including missing rows, deny, and incomplete replies, are terminal.
        auto snapshot = endpoint_http_get(endpoint, L"/v1/snapshot", kMaxSnapshotBytes);
        if (!snapshot.complete || snapshot.status != 200 || snapshot.body.empty()) return false;
        std::string entry, kind;
        if (!find_snapshot_entry(snapshot.body, relative, entry) ||
            !json_raw_member(entry, "kind", kind) || kind != "file" ||
            !json_raw_member(entry, "hash", hash) ||
            !json_raw_member(entry, "modified", modified) ||
            !json_raw_member(entry, "size", size)) return false;
    } else {
        trace(L"cloud: indexed version unavailable");
        return false;
    }
    if (hash.size() != 64) return false;
    for (char c : hash) if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) return false;
    if (modified.empty() || modified.size() > 24 || size.empty() || size.size() > 24) return false;
    for (char c : modified) if (c < '0' || c > '9') return false;
    for (char c : size) if (c < '0' || c > '9') return false;

    std::wstring query = L"/v1/thumbnail?path=" + encoded_path + L"&modified=" + narrow_to_wide(modified) +
        L"&size=" + narrow_to_wide(size) + L"&hash=" + narrow_to_wide(hash) + L"&max_edge=" + std::to_wstring(std::min<UINT>(cx, 1024));
    auto response = endpoint_http_get(endpoint, query, kMaxThumbnailBytes);
    if (!response.complete || response.status != 200 || response.body.empty()) {
        trace(L"cloud: thumbnail unavailable");
        return false;
    }
    auto ext = ext_key(path);
    const auto media_kind = cloudsync::shell_thumbnail_dispatch::classify_extension(ext);
    const auto source_kind = cloudsync::shell_thumbnail_dispatch::classify_cloud_source(response.source);
    if (!cloudsync::shell_thumbnail_dispatch::accept_cloud_source(source_kind, media_kind)) {
        trace(L"cloud: rejected fallback/unverified thumbnail source or unsupported media");
        DIAG_LOG(L"cloud: rejected source='" + response.source + L"' ext=" + ext);
        return false;
    }
    auto content_type = lower_copy(response.contentType);
    if (content_type.rfind(L"image/", 0) != 0) {
        trace(L"cloud: response was not an image");
        return false;
    }
    HBITMAP candidate = nullptr;
    WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
    if (FAILED(decode_memory_to_hbitmap(response.body, cx, &candidate, &alpha)) || !candidate) {
        trace(L"cloud: thumbnail decode failed");
        return false;
    }
    if (!verify_bitmap_authenticity(candidate, ext)) {
        DeleteObject(candidate);
        trace(L"cloud: rejected blank or default-icon thumbnail bitmap");
        return false;
    }
    *out_bitmap = candidate;
    *out_alpha = alpha;
    trace(source_kind == cloudsync::shell_thumbnail_dispatch::CloudThumbnailSource::Cloud ? L"cloud: WPS thumbnail returned" :
          source_kind == cloudsync::shell_thumbnail_dispatch::CloudThumbnailSource::Managed ? L"cloud: managed encrypted pack thumbnail returned" :
          L"cloud: thumbnail returned by local server");
    return true;
}

// ---- COM object -----------------------------------------------------------
class ThumbnailProvider final : public IThumbnailProvider, public IInitializeWithItem, public IInitializeWithFile {
    std::atomic<ULONG> refs{1};
    std::wstring path;

public:
    ThumbnailProvider() { ++g_objects; }
    ~ThumbnailProvider() { --g_objects; }
    ThumbnailProvider(const ThumbnailProvider&) = delete;
    ThumbnailProvider& operator=(const ThumbnailProvider&) = delete;

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid == IID_IUnknown || iid == __uuidof(IThumbnailProvider)) *out = static_cast<IThumbnailProvider*>(this);
        else if (iid == __uuidof(IInitializeWithItem)) *out = static_cast<IInitializeWithItem*>(this);
        else if (iid == __uuidof(IInitializeWithFile)) *out = static_cast<IInitializeWithFile*>(this);
        else return E_NOINTERFACE;
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override {
        auto remaining = --refs;
        if (!remaining) delete this;
        return remaining;
    }

    HRESULT STDMETHODCALLTYPE Initialize(IShellItem* item, DWORD) override {
        if (!item) return E_INVALIDARG;
        try {
            CoTaskString value;
            HRESULT hr = item->GetDisplayName(SIGDN_FILESYSPATH, &value.value);
            if (FAILED(hr) || !value.value) return FAILED(hr) ? hr : E_FAIL;
            path = value.value;
            DIAG_LOG(std::wstring(L"Initialize(item) path=") + path);
            return S_OK;
        } catch (const std::bad_alloc&) {
            return E_OUTOFMEMORY;
        } catch (...) {
            return E_FAIL;
        }
    }
    HRESULT STDMETHODCALLTYPE Initialize(LPCWSTR file_path, DWORD) override {
        if (!file_path || !*file_path) return E_INVALIDARG;
        try {
            path = file_path;
            DIAG_LOG(std::wstring(L"Initialize(file) path=") + path);
            return S_OK;
        } catch (const std::bad_alloc&) {
            return E_OUTOFMEMORY;
        } catch (...) {
            return E_FAIL;
        }
    }

    HRESULT STDMETHODCALLTYPE GetThumbnail(UINT cx, HBITMAP* out_bitmap, WTS_ALPHATYPE* out_alpha) override {
        if (!out_bitmap || !out_alpha) return E_POINTER;
        *out_bitmap = nullptr;
        *out_alpha = WTSAT_UNKNOWN;
        DIAG_LOG(std::wstring(L"GetThumbnail cx=") + std::to_wstring(cx) + L" path=" + path);
        if (path.empty()) return E_UNEXPECTED;
        if (cx < 16) cx = 16;
        if (cx > 1024) cx = 1024;
        try {
            auto file = normalize_path(path);
            DWORD attributes = GetFileAttributesW(file.c_str());
            if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_DIRECTORY)) return E_NOTIMPL;
            const bool recall=needs_recall(file,attributes);
            // No endpoint lookup (including its protected token) is needed
            // when the actual on-disk image/document already has a thumbnail.
            if(!recall){
                // Registered-root metadata only: no endpoint or token lookup.
                const bool strict=registered_root_match(file);
                bool changed=false;
                if(try_local_fallback(file,cx,out_bitmap,out_alpha,true,strict,&changed))return S_OK;
                if(changed){trace(L"local: current item changed; discard thumbnail");return E_FAIL;}
            }

            CloudEndpoint endpoint;
            bool cloud_scoped = false;
            try {
                cloud_scoped = find_endpoint(file, endpoint);
            } catch (...) { cloud_scoped = false; }
            if (cloud_scoped) {
                DIAG_LOG(endpoint.pipe.empty() ? (L"cloud_scoped endpoint port=" + std::to_wstring(endpoint.port))
                                               : (L"cloud_scoped endpoint pipe=" + endpoint.pipe));
                bool ok = false;
                try { ok = fetch_cloud_thumbnail(endpoint, file, cx, out_bitmap, out_alpha); } catch (...) { ok = false; }
                endpoint.wipe_token();
                if (ok) return S_OK;
                DIAG_LOG(L"cloud fetch failed");
                // A cloud-only placeholder must stay offline-only: opening it
                // for a local fallback would hydrate (download) the file.
                if (recall) { trace(L"cloud: failed for offline placeholder; no local fallback"); return E_FAIL; }
            } else if (recall && registered_root_match(file)) {
                // A registered CloudSync FOD root without a running cloud-media
                // server: avoid hydrating placeholders from Explorer.
                trace(L"cloud: no live cloud-media endpoint for registered root");
                return E_FAIL;
            }
            // Local inputs already tried above. Unavailable files belonging
            // to other providers retain the existing delegation behavior.
            if(recall&&!cloud_scoped&&try_local_fallback(file,cx,out_bitmap,out_alpha,false))return S_OK;
            DIAG_LOG(L"thumbnail unavailable");
            return E_FAIL;
        } catch (...) {
            if (*out_bitmap) { DeleteObject(*out_bitmap); *out_bitmap = nullptr; }
            *out_alpha = WTSAT_UNKNOWN;
            return E_FAIL;
        }
    }
};

class Factory final : public IClassFactory {
    std::atomic<ULONG> refs{1};
public:
    Factory() { ++g_objects; }
    ~Factory() { --g_objects; }
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID iid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (iid != IID_IUnknown && iid != IID_IClassFactory) return E_NOINTERFACE;
        *out = static_cast<IClassFactory*>(this);
        AddRef();
        return S_OK;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return ++refs; }
    ULONG STDMETHODCALLTYPE Release() override { auto n = --refs; if (!n) delete this; return n; }
    HRESULT STDMETHODCALLTYPE CreateInstance(IUnknown* outer, REFIID iid, void** out) override {
        if (!out) return E_POINTER;
        *out = nullptr;
        if (outer) return CLASS_E_NOAGGREGATION;
        auto* provider = new (std::nothrow) ThumbnailProvider();
        if (!provider) return E_OUTOFMEMORY;
        auto hr = provider->QueryInterface(iid, out);
        provider->Release();
        return hr;
    }
    HRESULT STDMETHODCALLTYPE LockServer(BOOL lock) override { if (lock) ++g_objects; else --g_objects; return S_OK; }
};
}  // namespace

BOOL WINAPI DllMain(HINSTANCE instance, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) { g_module = instance; DisableThreadLibraryCalls(instance); }
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID clsid, REFIID iid, void** out) {
    if (!out) return E_POINTER;
    *out = nullptr;
    if (!IsEqualCLSID(clsid, kThumbnailClsid)) return CLASS_E_CLASSNOTAVAILABLE;
    auto* factory = new (std::nothrow) Factory();
    if (!factory) return E_OUTOFMEMORY;
    auto hr = factory->QueryInterface(iid, out);
    factory->Release();
    return hr;
}

STDAPI DllCanUnloadNow() { return g_objects.load() == 0 ? S_OK : S_FALSE; }
