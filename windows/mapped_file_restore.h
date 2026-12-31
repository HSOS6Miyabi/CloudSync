#pragma once
// Safe `.clsy` extension restoration and one-time random-token open handoff.
// Toast XML arguments carry ONLY a 16-hex random token, never a filesystem path.
#include <windows.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <cstdint>
#include <cstdio>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

namespace mapped_file_restore {

struct RestoreResult {
    bool ok = false;
    std::wstring sourcePath;
    std::wstring targetPath;
    std::wstring oldName;
    std::wstring newName;
    std::wstring error;
    uint32_t volume = 0;
    uint64_t fileId = 0;
};

inline bool valid_token_hex(std::wstring_view token) noexcept {
    if (token.size() != 16) return false;
    for (wchar_t c : token) {
        if (!((c >= L'0' && c <= L'9') || (c >= L'a' && c <= L'f'))) return false;
    }
    return true;
}

inline uint64_t now_unix_ms() noexcept {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER ui{};
    ui.LowPart = ft.dwLowDateTime;
    ui.HighPart = ft.dwHighDateTime;
    constexpr uint64_t epochDiff100ns = 116444736000000000ULL;
    return ui.QuadPart > epochDiff100ns ? (ui.QuadPart - epochDiff100ns) / 10000ULL : 0ULL;
}

inline std::filesystem::path token_directory() {
    wchar_t localApp[32768]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", localApp, 32768);
    if (!n || n >= 32768) return {};
    return std::filesystem::path(std::wstring(localApp, n)) / L"CloudSync" / L"mapped-open-tokens";
}

inline bool read_file_identity(std::wstring const& path, uint32_t& volume, uint64_t& fileId) noexcept {
    volume = 0;
    fileId = 0;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_OPEN_NO_RECALL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION info{};
    BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    if (!ok || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return false;
    volume = info.dwVolumeSerialNumber;
    fileId = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    return fileId != 0;
}

inline bool is_symlink_or_mount_point(std::wstring const& path, DWORD attrs) noexcept {
    if ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return false;
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(path.c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) return true;
    FindClose(hFind);
    return fd.dwReserved0 == IO_REPARSE_TAG_SYMLINK || fd.dwReserved0 == IO_REPARSE_TAG_MOUNT_POINT;
}

inline bool valid_restored_leaf(std::wstring_view leaf) noexcept {
    if (leaf.empty() || leaf == L"." || leaf == L"..") return false;
    if (leaf.back() == L' ' || leaf.back() == L'.') return false;
    for (wchar_t c : leaf) {
        if (c < 0x20 || c == L'<' || c == L'>' || c == L':' || c == L'"' ||
            c == L'/' || c == L'\\' || c == L'|' || c == L'?' || c == L'*') return false;
    }
    return true;
}

inline RestoreResult restore_mapped_clsy_file(std::wstring const& rawPath) {
    RestoreResult res;
    if (rawPath.empty()) {
        res.error = L"No file path provided.";
        return res;
    }
    std::error_code ec;
    auto full = std::filesystem::absolute(std::filesystem::path(rawPath), ec);
    if (ec) {
        res.error = L"Invalid file path.";
        return res;
    }
    res.sourcePath = full.wstring();
    DWORD attrs = GetFileAttributesW(res.sourcePath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        res.error = L"File not found.";
        return res;
    }
    if ((attrs & FILE_ATTRIBUTE_DIRECTORY) != 0) {
        res.error = L"Directories are not supported.";
        return res;
    }
    if (is_symlink_or_mount_point(res.sourcePath, attrs)) {
        res.error = L"Links are not supported.";
        return res;
    }
    res.oldName = full.filename().wstring();
    constexpr std::wstring_view suffix = L".clsy";
    if (res.oldName.size() <= suffix.size()) {
        res.error = L"File name has nothing left after removing .clsy.";
        return res;
    }
    auto tail = std::wstring_view(res.oldName).substr(res.oldName.size() - suffix.size());
    if (CompareStringOrdinal(tail.data(), static_cast<int>(tail.size()),
            suffix.data(), static_cast<int>(suffix.size()), TRUE) != CSTR_EQUAL) {
        res.error = L"File does not end with .clsy.";
        return res;
    }
    res.newName = res.oldName.substr(0, res.oldName.size() - suffix.size());
    if (!valid_restored_leaf(res.newName)) {
        res.error = L"Restored file name is invalid.";
        return res;
    }
    auto target = full.parent_path() / res.newName;
    res.targetPath = target.wstring();
    if (GetFileAttributesW(res.targetPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
        res.error = L"Target file already exists; original file kept.";
        return res;
    }
    // Fail-closed: never overwrite an existing destination (flags = 0).
    if (!MoveFileExW(res.sourcePath.c_str(), res.targetPath.c_str(), 0)) {
        DWORD err = GetLastError();
        res.error = (err == ERROR_ALREADY_EXISTS || err == ERROR_FILE_EXISTS)
            ? L"Target file already exists; original file kept."
            : L"Unable to rename file.";
        return res;
    }
    if (!read_file_identity(res.targetPath, res.volume, res.fileId)) {
        res.error = L"Renamed, but unable to verify file identity.";
        return res;
    }
    res.ok = true;
    return res;
}

inline void sweep_expired_tokens(std::filesystem::path const& dir, uint64_t nowMs) noexcept {
    std::error_code ec;
    if (!std::filesystem::exists(dir, ec) || ec) return;
    for (auto const& entry : std::filesystem::directory_iterator(dir, ec)) {
        if (ec) break;
        if (!entry.is_regular_file(ec) || entry.path().extension() != L".tok") continue;
        std::wifstream in(entry.path());
        uint64_t expiry = 0;
        if (!(in >> expiry) || expiry < nowMs) {
            in.close();
            std::error_code delEc;
            std::filesystem::remove(entry.path(), delEc);
        }
    }
}

inline std::wstring save_open_token(RestoreResult const& res, uint64_t ttlMs = 10ULL * 60ULL * 1000ULL) {
    if (!res.ok || res.targetPath.empty() || !res.fileId) return {};
    auto dir = token_directory();
    if (dir.empty()) return {};
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    if (ec) return {};
    const uint64_t nowMs = now_unix_ms();
    sweep_expired_tokens(dir, nowMs);

    GUID id{};
    if (FAILED(CoCreateGuid(&id))) return {};
    uint64_t rnd = 0;
    memcpy(&rnd, id.Data4, sizeof(rnd));
    wchar_t hex[17]{};
    swprintf_s(hex, L"%016llx", static_cast<unsigned long long>(rnd));
    std::wstring token(hex);

    auto path = dir / (token + L".tok");
    // UTF-8 file: line1=expiry_ms, line2=volume, line3=fileId, line4=targetPath
    int needed = WideCharToMultiByte(CP_UTF8, 0, res.targetPath.data(),
        static_cast<int>(res.targetPath.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return {};
    std::string utf8Path(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, res.targetPath.data(),
        static_cast<int>(res.targetPath.size()), utf8Path.data(), needed, nullptr, nullptr);

    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return {};
    out << (nowMs + ttlMs) << "\n" << res.volume << "\n" << res.fileId << "\n" << utf8Path << "\n";
    out.close();
    if (!out) return {};
    return token;
}

inline bool read_and_consume_token(std::wstring_view tokenHex, uint32_t& volume, uint64_t& fileId, std::wstring& targetPath) {
    volume = 0;
    fileId = 0;
    targetPath.clear();
    if (!valid_token_hex(tokenHex)) return false;
    auto dir = token_directory();
    if (dir.empty()) return false;
    auto path = dir / (std::wstring(tokenHex) + L".tok");
    std::ifstream in(path, std::ios::binary);
    if (!in) return false;
    uint64_t expiry = 0;
    if (!(in >> expiry >> volume >> fileId)) {
        in.close();
        std::error_code ec;
        std::filesystem::remove(path, ec);
        return false;
    }
    in.get(); // consume '\n'
    std::string utf8Path;
    std::getline(in, utf8Path);
    in.close();
    // Single-use token: delete immediately on read.
    std::error_code ec;
    std::filesystem::remove(path, ec);
    if (expiry < now_unix_ms() || utf8Path.empty() || !fileId) return false;
    int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8Path.data(),
        static_cast<int>(utf8Path.size()), nullptr, 0);
    if (wlen <= 0) return false;
    targetPath.resize(static_cast<size_t>(wlen));
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8Path.data(),
        static_cast<int>(utf8Path.size()), targetPath.data(), wlen);
    return true;
}

inline bool reveal_in_explorer(std::wstring const& targetPath) noexcept {
    PIDLIST_ABSOLUTE pidl = ILCreateFromPathW(targetPath.c_str());
    if (pidl) {
        HRESULT hr = SHOpenFolderAndSelectItems(pidl, 0, nullptr, 0);
        ILFree(pidl);
        if (SUCCEEDED(hr)) return true;
    }
    std::wstring arg = L"/select,\"" + targetPath + L"\"";
    auto result = reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"open", L"explorer.exe", arg.c_str(), nullptr, SW_SHOWNORMAL));
    return result > 32;
}

inline bool execute_open_token(std::wstring const& tokenHex, bool openFolder) noexcept {
    try {
        uint32_t expectedVol = 0;
        uint64_t expectedId = 0;
        std::wstring targetPath;
        if (!read_and_consume_token(tokenHex, expectedVol, expectedId, targetPath)) return false;
        uint32_t actualVol = 0;
        uint64_t actualId = 0;
        if (!read_file_identity(targetPath, actualVol, actualId)) return false;
        if (actualVol != expectedVol || actualId != expectedId) return false;
        if (openFolder) return reveal_in_explorer(targetPath);
        auto parent = std::filesystem::path(targetPath).parent_path().wstring();
        auto result = reinterpret_cast<INT_PTR>(ShellExecuteW(nullptr, L"open", targetPath.c_str(),
            nullptr, parent.empty() ? nullptr : parent.c_str(), SW_SHOWNORMAL));
        return result > 32;
    } catch (...) {
        return false;
    }
}

} // namespace mapped_file_restore
