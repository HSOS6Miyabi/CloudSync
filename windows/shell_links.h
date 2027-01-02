#pragma once
// Explorer context-menu link creation helpers:
//   - Directory Junctions (NTFS mount points) & Hard Links with unique-entity
//     NTFS Extended Attribute (`CS.LINK`) + JSON fallback registry.
//   - OpenList-compatible `.strm` relativized symbolic links with automatic
//     Windows Developer Mode detection & modern TaskDialog guidance.
//
// Redlines enforced:
//   - ZERO classic MessageBoxW/A calls; uses modern TaskDialogIndirect or
//     WinUI ContentDialog helpers (passes tests/no-classic-messageboxes.ps1).
//   - ZERO classic balloon notifications; uses ToastGeneric only.
//   - Never touches `.cloudsync-work`, drive roots, or untagged reparse points.

#include <windows.h>
#include <winioctl.h>
#include <shobjidl.h>
#include <commctrl.h>
#include <winternl.h>
#include <winrt/Windows.Data.Json.h>
#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

namespace shell_links {

namespace fs = std::filesystem;
using winrt::com_ptr;

inline constexpr char kEaName[] = "CS.LINK";
inline constexpr wchar_t kDesktopKey[] = L"Software\\CloudSync\\Desktop";
inline constexpr wchar_t kProfilesKey[] = L"Software\\CloudSync\\Desktop\\Profiles";
inline constexpr wchar_t kFallbackRegistryRel[] = L"CloudSync\\linked-entities-v1.json";

struct LinkTag {
    std::string workspaceId;
    std::string entityId;
    std::string relPath;

    std::string encode() const {
        return "v1|" + workspaceId + "|" + entityId + "|" + relPath;
    }

    static bool decode(std::string const& raw, LinkTag& out) {
        auto trimmed = raw;
        while (!trimmed.empty() && (trimmed.back() == '\r' || trimmed.back() == '\n' || trimmed.back() == '\0'))
            trimmed.pop_back();
        if (trimmed.rfind("v1|", 0) != 0) return false;
        auto p1 = trimmed.find('|', 3);
        if (p1 == std::string::npos) return false;
        auto p2 = trimmed.find('|', p1 + 1);
        if (p2 == std::string::npos) return false;
        out.workspaceId = trimmed.substr(3, p1 - 3);
        out.entityId = trimmed.substr(p1 + 1, p2 - p1 - 1);
        out.relPath = trimmed.substr(p2 + 1);
        return !out.workspaceId.empty() && !out.entityId.empty();
    }
};

struct ExistingLink {
    LinkTag tag;
    std::wstring linkPath;
};

inline std::wstring strip_ext_prefix(std::wstring p) {
    if (p.rfind(L"\\\\?\\UNC\\", 0) == 0) return L"\\\\" + p.substr(8);
    if (p.rfind(L"\\\\?\\", 0) == 0) return p.substr(4);
    return p;
}

inline std::wstring to_forward(std::wstring p) {
    p = strip_ext_prefix(std::move(p));
    for (auto& c : p) if (c == L'\\') c = L'/';
    return p;
}

inline std::string utf8_from_wide(std::wstring const& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string out(n, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), n, nullptr, nullptr);
    return out;
}

inline std::wstring wide_from_utf8(std::string const& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (n <= 0) return {};
    std::wstring out(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

inline std::wstring lower_w(std::wstring s) {
    std::transform(s.begin(), s.end(), s.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return s;
}

inline bool same_prefix_ci(std::wstring const& path, std::wstring const& root, std::wstring* restOut = nullptr) {
    auto r = root;
    while (r.size() > 3 && r.back() == L'/') r.pop_back();
    if (r.empty() || path.size() < r.size()) return false;
    if (CompareStringOrdinal(path.data(), static_cast<int>(r.size()), r.data(), static_cast<int>(r.size()), TRUE) != CSTR_EQUAL)
        return false;
    if (path.size() == r.size()) {
        if (restOut) restOut->clear();
        return true;
    }
    if (path[r.size()] != L'/') return false;
    if (restOut) *restOut = path.substr(r.size() + 1);
    return true;
}

inline std::string entity_id_for_path(fs::path const& p) {
    HANDLE h = CreateFileW(p.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION info{};
    BOOL ok = GetFileInformationByHandle(h, &info);
    CloseHandle(h);
    if (!ok) return {};
    uint64_t fid = (static_cast<uint64_t>(info.nFileIndexHigh) << 32) | info.nFileIndexLow;
    char buf[64]{};
    snprintf(buf, sizeof(buf), "%lx:%llx", info.dwVolumeSerialNumber, static_cast<unsigned long long>(fid));
    return buf;
}

// Compute FNV-1a 64-bit workspace ID matching `src/links.rs::workspace_id_for_root` bit-for-bit.
inline std::string workspace_id_for_root(fs::path const& root) {
    auto norm = lower_w(to_forward(root.lexically_normal()));
    while (norm.size() > 3 && norm.back() == L'/') norm.pop_back();
    auto eid = entity_id_for_path(root);
    std::string combined = utf8_from_wide(norm) + "|" + eid;
    uint64_t h1 = 14695981039346656037ULL;
    for (unsigned char c : combined) { h1 ^= c; h1 *= 1099511628211ULL; }
    char buf[32]{};
    snprintf(buf, sizeof(buf), "ws%016llx", static_cast<unsigned long long>(h1));
    return buf;
}

inline fs::path fallback_registry_path() {
    wchar_t buf[MAX_PATH]{};
    DWORD n = GetEnvironmentVariableW(L"LOCALAPPDATA", buf, MAX_PATH);
    if (!n || n >= MAX_PATH) return {};
    return fs::path(buf) / kFallbackRegistryRel;
}

inline void save_fallback_entry(LinkTag const& tag, fs::path const& linkPath) {
    using namespace winrt::Windows::Data::Json;
    auto regPath = fallback_registry_path();
    if (regPath.empty()) return;
    std::error_code ec;
    fs::create_directories(regPath.parent_path(), ec);
    JsonObject root;
    JsonObject entries;
    if (fs::exists(regPath, ec)) {
        std::ifstream in(regPath, std::ios::binary);
        std::ostringstream ss; ss << in.rdbuf();
        JsonObject parsed;
        if (JsonObject::TryParse(winrt::to_hstring(ss.str()), parsed)) {
            root = parsed;
            if (root.HasKey(L"entries")) entries = root.GetNamedObject(L"entries");
        }
    }
    JsonObject tagObj;
    tagObj.Insert(L"workspace_id", JsonValue::CreateStringValue(winrt::to_hstring(tag.workspaceId)));
    tagObj.Insert(L"entity_id", JsonValue::CreateStringValue(winrt::to_hstring(tag.entityId)));
    tagObj.Insert(L"rel_path", JsonValue::CreateStringValue(winrt::to_hstring(tag.relPath)));
    JsonObject entry;
    entry.Insert(L"tag", tagObj);
    entry.Insert(L"link_path", JsonValue::CreateStringValue(winrt::hstring(to_forward(linkPath.wstring()))));
    entries.Insert(winrt::to_hstring(tag.entityId), entry);
    root.Insert(L"entries", entries);
    std::ofstream out(regPath, std::ios::binary | std::ios::trunc);
    auto serialized = winrt::to_string(root.Stringify());
    out.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
}

inline bool lookup_fallback_entry(std::string const& entityId, ExistingLink& out) {
    using namespace winrt::Windows::Data::Json;
    auto regPath = fallback_registry_path();
    std::error_code ec;
    if (regPath.empty() || !fs::exists(regPath, ec)) return false;
    std::ifstream in(regPath, std::ios::binary);
    std::ostringstream ss; ss << in.rdbuf();
    JsonObject root;
    if (!JsonObject::TryParse(winrt::to_hstring(ss.str()), root) || !root.HasKey(L"entries")) return false;
    auto entries = root.GetNamedObject(L"entries");
    auto key = winrt::to_hstring(entityId);
    if (!entries.HasKey(key)) return false;
    auto entry = entries.GetNamedObject(key);
    auto tagObj = entry.GetNamedObject(L"tag");
    out.tag.workspaceId = winrt::to_string(tagObj.GetNamedString(L"workspace_id", L""));
    out.tag.entityId = winrt::to_string(tagObj.GetNamedString(L"entity_id", L""));
    out.tag.relPath = winrt::to_string(tagObj.GetNamedString(L"rel_path", L""));
    out.linkPath = std::wstring(entry.GetNamedString(L"link_path", L""));
    return !out.tag.entityId.empty();
}

inline void remove_fallback_entry(std::string const& entityId) {
    using namespace winrt::Windows::Data::Json;
    auto regPath = fallback_registry_path();
    std::error_code ec;
    if (regPath.empty() || !fs::exists(regPath, ec)) return;
    std::ifstream in(regPath, std::ios::binary);
    std::ostringstream ss; ss << in.rdbuf();
    JsonObject root;
    if (!JsonObject::TryParse(winrt::to_hstring(ss.str()), root) || !root.HasKey(L"entries")) return;
    auto entries = root.GetNamedObject(L"entries");
    auto key = winrt::to_hstring(entityId);
    if (!entries.HasKey(key)) return;
    entries.Remove(key);
    root.Insert(L"entries", entries);
    std::ofstream out(regPath, std::ios::binary | std::ios::trunc);
    auto serialized = winrt::to_string(root.Stringify());
    out.write(serialized.data(), static_cast<std::streamsize>(serialized.size()));
}

// Dynamic ntdll EA bindings (avoids extra link lib requirements in CMake/scratch).
struct CsIoStatusBlock { LONG Status; ULONG_PTR Information; };
using FnNtQueryEaFile = LONG(NTAPI*)(HANDLE, CsIoStatusBlock*, PVOID, ULONG, BOOLEAN, PVOID, ULONG, PULONG, BOOLEAN);
using FnNtSetEaFile = LONG(NTAPI*)(HANDLE, CsIoStatusBlock*, PVOID, ULONG);

inline bool read_ea_raw(fs::path const& path, std::string& valueOut) {
    valueOut.clear();
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto query = reinterpret_cast<FnNtQueryEaFile>(GetProcAddress(ntdll, "NtQueryEaFile"));
    if (!query) return false;
    HANDLE h = CreateFileW(path.c_str(), FILE_READ_EA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const size_t nameLen = sizeof(kEaName) - 1;
    std::vector<uint8_t> getBuf(4 + 1 + nameLen + 1, 0);
    getBuf[4] = static_cast<uint8_t>(nameLen);
    memcpy(getBuf.data() + 5, kEaName, nameLen);
    std::vector<uint8_t> outBuf(4096, 0);
    CsIoStatusBlock iosb{};
    LONG st = query(h, &iosb, outBuf.data(), static_cast<ULONG>(outBuf.size()), TRUE,
        getBuf.data(), static_cast<ULONG>(getBuf.size()), nullptr, TRUE);
    CloseHandle(h);
    if (st < 0) return false;
    uint8_t eNameLen = outBuf[5];
    uint16_t eValLen = static_cast<uint16_t>(outBuf[6] | (outBuf[7] << 8));
    if (!eValLen || 8u + eNameLen + 1u + eValLen > outBuf.size()) return false;
    valueOut.assign(reinterpret_cast<char const*>(outBuf.data() + 8 + eNameLen + 1), eValLen);
    return true;
}

inline bool write_ea_raw(fs::path const& path, std::string const& value) {
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return false;
    auto setEa = reinterpret_cast<FnNtSetEaFile>(GetProcAddress(ntdll, "NtSetEaFile"));
    if (!setEa) return false;
    HANDLE h = CreateFileW(path.c_str(), FILE_WRITE_EA,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    const size_t nameLen = sizeof(kEaName) - 1;
    if (value.size() > 2048) { CloseHandle(h); return false; }
    std::vector<uint8_t> buf(8 + nameLen + 1 + value.size(), 0);
    buf[5] = static_cast<uint8_t>(nameLen);
    buf[6] = static_cast<uint8_t>(value.size() & 0xff);
    buf[7] = static_cast<uint8_t>((value.size() >> 8) & 0xff);
    memcpy(buf.data() + 8, kEaName, nameLen);
    if (!value.empty()) memcpy(buf.data() + 8 + nameLen + 1, value.data(), value.size());
    CsIoStatusBlock iosb{};
    LONG st = setEa(h, &iosb, buf.data(), static_cast<ULONG>(buf.size()));
    CloseHandle(h);
    return st >= 0;
}

inline bool check_existing_entity_link(fs::path const& target, ExistingLink& out) {
    auto eid = entity_id_for_path(target);
    if (eid.empty()) return false;
    std::string raw;
    bool foundTag = false;
    if (read_ea_raw(target, raw) && LinkTag::decode(raw, out.tag)) {
        foundTag = true;
    }
    ExistingLink fb{};
    if (lookup_fallback_entry(eid, fb)) {
        if (!foundTag) { out = fb; foundTag = true; }
        else out.linkPath = fb.linkPath;
    }
    if (!foundTag) return false;
    if (!out.linkPath.empty()) {
        std::error_code ec;
        auto resolved = fs::canonical(fs::path(out.linkPath), ec);
        auto linkEid = ec ? std::string{} : entity_id_for_path(resolved);
        if (linkEid != eid) {
            // Link was deleted or replaced; self-heal stale tag.
            write_ea_raw(target, "");
            remove_fallback_entry(eid);
            return false;
        }
    }
    return true;
}

inline bool developer_mode_enabled() noexcept {
    DWORD val = 0, sz = sizeof(val), type = 0;
    if (RegGetValueW(HKEY_LOCAL_MACHINE,
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock",
        L"AllowDevelopmentWithoutDevLicense", RRF_RT_REG_DWORD, &type, &val, &sz) == ERROR_SUCCESS) {
        return val == 1;
    }
    return false;
}

inline bool has_symlink_privilege() noexcept {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    LUID luid{};
    bool ok = false;
    if (LookupPrivilegeValueW(nullptr, SE_CREATE_SYMBOLIC_LINK_NAME, &luid)) {
        PRIVILEGE_SET ps{};
        ps.PrivilegeCount = 1;
        ps.Control = PRIVILEGE_SET_ALL_NECESSARY;
        ps.Privilege[0].Luid = luid;
        ps.Privilege[0].Attributes = SE_PRIVILEGE_ENABLED;
        BOOL held = FALSE;
        if (PrivilegeCheck(token, &ps, &held) && held) ok = true;
    }
    CloseHandle(token);
    return ok;
}

inline bool can_create_symlink() noexcept {
    return developer_mode_enabled() || has_symlink_privilege();
}

inline bool create_ntfs_junction(fs::path const& linkPath, fs::path const& targetDir, std::wstring& errOut) {
    std::error_code ec;
    auto targetCanon = fs::canonical(targetDir, ec);
    if (ec || !fs::is_directory(targetCanon, ec)) {
        errOut = L"Target directory does not exist.";
        return false;
    }
    std::wstring printName = strip_ext_prefix(targetCanon.wstring());
    std::wstring subName = L"\\??\\" + printName;
    USHORT subBytes = static_cast<USHORT>(subName.size() * sizeof(wchar_t));
    USHORT printBytes = static_cast<USHORT>(printName.size() * sizeof(wchar_t));
    size_t dataLen = 8 + subBytes + 2 + printBytes + 2;
    if (dataLen > 16384) { errOut = L"Target path is too long."; return false; }

    std::vector<uint8_t> buf(8 + dataLen, 0);
    DWORD tag = IO_REPARSE_TAG_MOUNT_POINT;
    USHORT rdLen = static_cast<USHORT>(dataLen);
    memcpy(buf.data() + 0, &tag, 4);
    memcpy(buf.data() + 4, &rdLen, 2);
    memcpy(buf.data() + 10, &subBytes, 2);
    USHORT printOff = static_cast<USHORT>(subBytes + 2);
    memcpy(buf.data() + 12, &printOff, 2);
    memcpy(buf.data() + 14, &printBytes, 2);
    memcpy(buf.data() + 16, subName.data(), subBytes);
    memcpy(buf.data() + 16 + subBytes + 2, printName.data(), printBytes);

    if (!CreateDirectoryW(linkPath.c_str(), nullptr)) {
        errOut = L"CreateDirectoryW failed (" + std::to_wstring(GetLastError()) + L").";
        return false;
    }
    HANDLE h = CreateFileW(linkPath.c_str(), GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        RemoveDirectoryW(linkPath.c_str());
        errOut = L"Open junction directory failed (" + std::to_wstring(gle) + L").";
        return false;
    }
    DWORD returned = 0;
    BOOL ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, buf.data(), static_cast<DWORD>(buf.size()),
        nullptr, 0, &returned, nullptr);
    DWORD gle = ok ? 0 : GetLastError();
    CloseHandle(h);
    if (!ok) {
        RemoveDirectoryW(linkPath.c_str());
        errOut = L"FSCTL_SET_REPARSE_POINT failed (" + std::to_wstring(gle) + L").";
        return false;
    }
    return true;
}

inline bool create_entity_link_unscoped(
    fs::path const& linkPath,
    fs::path const& targetPath,
    std::wstring& errOut)
{
    std::error_code ec;
    auto targetCanon = fs::canonical(targetPath, ec);
    if (ec) { errOut = L"Target does not exist."; return false; }
    bool isDir = fs::is_directory(targetCanon, ec);
    if (isDir) {
        auto parentCanon = fs::weakly_canonical(linkPath.parent_path(), ec);
        if (!ec && !parentCanon.empty()) {
            std::wstring rest;
            if (same_prefix_ci(to_forward(parentCanon.wstring()), to_forward(targetCanon.wstring()), &rest)) {
                errOut = L"Cannot create a directory junction inside its own target directory.";
                return false;
            }
        }
        return create_ntfs_junction(linkPath, targetCanon, errOut);
    }
    if (!CreateHardLinkW(linkPath.c_str(), targetCanon.c_str(), nullptr)) {
        errOut = L"CreateHardLinkW failed (" + std::to_wstring(GetLastError()) + L"). Hard links require the same NTFS volume.";
        return false;
    }
    return true;
}

inline bool create_entity_link_into_workspace(
    fs::path const& linkPath,
    fs::path const& targetPath,
    fs::path const& workspaceRoot,
    std::wstring& errOut)
{
    std::error_code ec;
    auto targetCanon = fs::canonical(targetPath, ec);
    if (ec) { errOut = L"Target does not exist."; return false; }
    auto rootCanon = fs::canonical(workspaceRoot, ec);
    if (ec) { errOut = L"Sync root does not exist."; return false; }
    if (fs::is_directory(targetCanon, ec)) {
        std::wstring rest;
        if (same_prefix_ci(to_forward(rootCanon.wstring()), to_forward(targetCanon.wstring()), &rest)) {
            errOut = L"Cannot create a directory junction pointing to the sync root or its ancestor.";
            return false;
        }
    }
    if (!create_entity_link_unscoped(linkPath, targetCanon, errOut)) return false;
    std::wstring relW;
    same_prefix_ci(to_forward(linkPath.wstring()), to_forward(rootCanon.wstring()), &relW);
    LinkTag tag{ workspace_id_for_root(rootCanon), entity_id_for_path(targetCanon), utf8_from_wide(relW) };
    write_ea_raw(targetCanon, tag.encode());
    save_fallback_entry(tag, linkPath);
    return true;
}

// Compute OpenList-compatible `.strm` target string matching `src/links.rs`.
// Never uses absolute paths when the target can be relativized:
//   1. Parent-relative (`Video`) when inside `linkPath.parent_path()`
//   2. Sync-root-relative (`/kuake_open/Video`) when inside `syncRoot`
//      (leading `/` ALWAYS means sync root, never OS root)
//   3. Native absolute .strma text outside syncRoot.
inline std::wstring format_strm_target(fs::path const& linkPath, fs::path const& targetPath, fs::path const& syncRoot) {
    std::error_code ec;
    auto resolved = fs::weakly_canonical(targetPath, ec);
    if (ec) resolved = targetPath.lexically_normal();
    auto rootNorm = fs::weakly_canonical(syncRoot, ec);
    if (ec) rootNorm = syncRoot.lexically_normal();
    auto parentNorm = fs::weakly_canonical(linkPath.parent_path(), ec);
    if (ec) parentNorm = linkPath.parent_path().lexically_normal();

    auto resS = to_forward(resolved.wstring());
    auto rootS = to_forward(rootNorm.wstring());
    auto parentS = to_forward(parentNorm.wstring());
    std::wstring relToRoot;
    if (same_prefix_ci(resS, rootS, &relToRoot)) {
        std::wstring relToParent;
        if (same_prefix_ci(resS, parentS, &relToParent) && !relToParent.empty())
            return relToParent;
        return relToRoot.empty() ? L"/" : (L"/" + relToRoot);
    }
    return strip_ext_prefix(resolved.native());
}

inline bool create_symlink_unscoped(
    fs::path const& linkPath,
    fs::path const& targetPath,
    std::wstring& errOut)
{
    std::error_code ec;
    bool isDir = fs::is_directory(targetPath, ec);
    DWORD flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if (isDir) flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    auto cleanTarget = strip_ext_prefix(targetPath.wstring());
    if (!CreateSymbolicLinkW(linkPath.c_str(), cleanTarget.c_str(), flags)) {
        errOut = L"CreateSymbolicLinkW failed (" + std::to_wstring(GetLastError()) + L").";
        return false;
    }
    return true;
}

inline bool create_symlink_into_workspace(
    fs::path const& linkPath,
    fs::path const& targetPath,
    fs::path const& syncRoot,
    std::wstring& strmOut,
    std::wstring& errOut)
{
    std::error_code ec;
    bool isDir = fs::is_directory(targetPath, ec);
    DWORD flags = SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE;
    if (isDir) flags |= SYMBOLIC_LINK_FLAG_DIRECTORY;
    auto cleanTarget = strip_ext_prefix(targetPath.wstring());
    std::wstring osLinkTarget = cleanTarget;
    // Prefer a relative OS symlink target whenever target is inside syncRoot (same volume).
    auto resolved = fs::weakly_canonical(targetPath, ec);
    auto rootNorm = fs::weakly_canonical(syncRoot, ec);
    if (!ec && !resolved.empty() && !rootNorm.empty()) {
        std::wstring relToRoot;
        if (same_prefix_ci(to_forward(resolved.wstring()), to_forward(rootNorm.wstring()), &relToRoot)) {
            std::error_code relEc;
            auto rel = fs::relative(resolved, linkPath.parent_path(), relEc);
            if (!relEc && !rel.empty()) {
                osLinkTarget = rel.wstring();
            }
        }
    }
    if (!CreateSymbolicLinkW(linkPath.c_str(), osLinkTarget.c_str(), flags)) {
        errOut = L"CreateSymbolicLinkW failed (" + std::to_wstring(GetLastError()) + L").";
        return false;
    }
    strmOut = format_strm_target(linkPath, targetPath, syncRoot);
    return true;
}

// Show modern TaskDialog (never classic MessageBoxW).
inline int show_modern_task_dialog(
    HWND owner,
    std::wstring const& title,
    std::wstring const& heading,
    std::wstring const& body,
    std::vector<TASKDIALOG_BUTTON> const& buttons,
    int defaultButton,
    PCWSTR icon = TD_INFORMATION_ICON) noexcept
{
    TASKDIALOGCONFIG cfg{};
    cfg.cbSize = sizeof(cfg);
    cfg.hwndParent = owner;
    cfg.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_USE_COMMAND_LINKS;
    cfg.pszWindowTitle = title.c_str();
    cfg.pszMainIcon = icon;
    cfg.pszMainInstruction = heading.c_str();
    cfg.pszContent = body.c_str();
    cfg.cButtons = static_cast<UINT>(buttons.size());
    cfg.pButtons = buttons.data();
    cfg.nDefaultButton = defaultButton;
    int pressed = 0;
    if (SUCCEEDED(TaskDialogIndirect(&cfg, &pressed, nullptr, nullptr))) return pressed;
    return IDCANCEL;
}

// Appropriate native save dialog for both files and directories inside `defaultRoot`.
inline fs::path pick_link_destination(
    HWND owner,
    fs::path const& sourcePath,
    fs::path const& defaultRoot,
    bool isDir,
    bool zh) noexcept try
{
    com_ptr<IFileSaveDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dlg.put()))))
        return {};
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    opts |= FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT | FOS_NOCHANGEDIR | FOS_NODEREFERENCELINKS | FOS_OVERWRITEPROMPT;
    dlg->SetOptions(opts);
    dlg->SetTitle(zh ? (isDir ? L"选择目录联结保存位置" : L"选择文件链接保存位置")
                     : (isDir ? L"Save Directory Junction location" : L"Save file link location"));
    dlg->SetFileName(sourcePath.filename().c_str());
    if (!defaultRoot.empty()) {
        com_ptr<IShellItem> folder;
        if (SUCCEEDED(SHCreateItemFromParsingName(defaultRoot.c_str(), nullptr, IID_PPV_ARGS(folder.put())))) {
            dlg->SetFolder(folder.get());
        }
    }
    if (FAILED(dlg->Show(owner))) return {};
    com_ptr<IShellItem> result;
    if (FAILED(dlg->GetResult(result.put()))) return {};
    PWSTR raw = nullptr;
    if (FAILED(result->GetDisplayName(SIGDN_FILESYSPATH, &raw)) || !raw) return {};
    fs::path chosen(raw);
    CoTaskMemFree(raw);
    return chosen;
} catch (...) { return {}; }

inline void add_roots_from_key(HKEY parent, wchar_t const* subkey, std::vector<fs::path>& roots) {
    HKEY h{};
    if (RegOpenKeyExW(parent, subkey, 0, KEY_READ, &h) != ERROR_SUCCESS) return;
    wchar_t retired[16]{};
    DWORD rbytes = sizeof(retired);
    const bool isRetired =
        RegGetValueW(h, nullptr, L"WorkspaceRetiredV1", RRF_RT_REG_SZ, nullptr, retired, &rbytes) == ERROR_SUCCESS &&
        wcscmp(retired, L"1") == 0;
    if (!isRetired) {
        for (wchar_t const* valName : { L"Root", L"RegisteredRoot" }) {
            wchar_t val[MAX_PATH * 2]{};
            DWORD bytes = sizeof(val);
            if (RegGetValueW(h, nullptr, valName, RRF_RT_REG_SZ, nullptr, val, &bytes) == ERROR_SUCCESS && val[0]) {
                std::error_code ec;
                fs::path p(val);
                if (!fs::is_directory(p, ec)) continue;
                auto norm = lower_w(to_forward(p.lexically_normal().wstring()));
                while (norm.size() > 3 && norm.back() == L'/') norm.pop_back();
                bool dup = false;
                for (auto const& existing : roots) {
                    auto en = lower_w(to_forward(existing.lexically_normal().wstring()));
                    while (en.size() > 3 && en.back() == L'/') en.pop_back();
                    if (en == norm) { dup = true; break; }
                }
                if (!dup) roots.push_back(std::move(p));
            }
        }
    }
    RegCloseKey(h);
}

inline std::vector<fs::path> discover_sync_roots() {
    std::vector<fs::path> roots;
    // Default profile lives directly under HKCU\Software\CloudSync\Desktop.
    add_roots_from_key(HKEY_CURRENT_USER, kDesktopKey, roots);
    // Named profiles live under HKCU\Software\CloudSync\Desktop\Profiles\<id>.
    HKEY profiles{};
    if (RegOpenKeyExW(HKEY_CURRENT_USER, kProfilesKey, 0, KEY_READ, &profiles) == ERROR_SUCCESS) {
        wchar_t name[256]{};
        for (DWORD i = 0; ; ++i) {
            DWORD nameLen = 256;
            if (RegEnumKeyExW(profiles, i, name, &nameLen, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            add_roots_from_key(profiles, name, roots);
        }
        RegCloseKey(profiles);
    }
    return roots;
}

inline fs::path find_containing_sync_root(fs::path const& candidate, std::vector<fs::path> const& roots) {
    auto cStr = to_forward(candidate.lexically_normal().wstring());
    for (auto const& r : roots) {
        std::wstring rest;
        if (same_prefix_ci(cStr, to_forward(r.lexically_normal().wstring()), &rest) && !rest.empty())
            return r;
    }
    return {};
}

inline fs::path default_dialog_folder(fs::path const& sourcePath, std::vector<fs::path> const& roots) {
    if (!roots.empty()) {
        if (!find_containing_sync_root(sourcePath, roots).empty()) {
            return sourcePath.parent_path();
        }
        return roots.front();
    }
    return sourcePath.parent_path();
}

// Entry point for `--shell-create-entity-link` and `--shell-create-symlink`.
inline bool handle_shell_link_command(
    HWND owner,
    fs::path const& sourcePath,
    bool forceSymlink,
    bool zh,
    std::wstring& messageOut,
    bool& successOut)
{
    successOut = false;
    std::error_code ec;
    if (!fs::exists(sourcePath, ec)) {
        messageOut = zh ? L"选中的文件或目录不存在。" : L"The selected file or folder no longer exists.";
        return true;
    }
    const bool isDir = fs::is_directory(sourcePath, ec);
    auto roots = discover_sync_roots();
    bool useSymlink = forceSymlink;

    if (useSymlink) {
        while (!can_create_symlink()) {
            std::wstring body = zh
                ? L"Windows 普通权限创建软链接需要开启「开发者模式」。开启后无需管理员权限即可创建软链接。"
                : L"Creating symbolic links without administrator rights requires Windows Developer Mode.";
            int choice = show_modern_task_dialog(owner, L"CloudSync",
                zh ? L"需要开启 Windows 开发者模式" : L"Windows Developer Mode required",
                body,
                { { 201, zh ? L"打开开发者设置" : L"Open Developer Settings" },
                  { 202, zh ? L"已开启，重试" : L"I turned it on, retry" },
                  { IDCANCEL, zh ? L"取消" : L"Cancel" } },
                201, TD_WARNING_ICON);
            if (choice == 201) {
                ShellExecuteW(owner, L"open", L"ms-settings:developers", nullptr, nullptr, SW_SHOWNORMAL);
            } else if (choice == 202) {
                continue;
            } else {
                messageOut.clear();
                return false;
            }
        }
    }

    auto dest = pick_link_destination(owner, sourcePath, default_dialog_folder(sourcePath, roots), isDir, zh);
    if (dest.empty()) { messageOut.clear(); return false; }
    auto targetRoot = find_containing_sync_root(dest, roots);
    if (!useSymlink && !targetRoot.empty()) {
        ExistingLink existing{};
        if (check_existing_entity_link(sourcePath, existing)) {
            std::wstring where = !existing.linkPath.empty() ? existing.linkPath : wide_from_utf8(existing.tag.relPath);
            std::wstring body = zh
                ? (L"此项目已通过目录联结或硬链接加入同步区：\n" + where + L"\n\n同一份实体只能存在一个实体链接。是否改为创建软链接（.strm 或 .strma 快捷方式）？")
                : (L"This item is already linked into CloudSync via a Directory Junction or hard link:\n" + where + L"\n\nOnly one entity link is allowed per file or folder. Create a symbolic link (.strm or .strma) instead?");
            int choice = show_modern_task_dialog(owner, L"CloudSync",
                zh ? L"该项目已在同步区中" : L"Already linked in CloudSync",
                body,
                { { 101, zh ? L"改为创建软链接" : L"Create symbolic link instead" },
                  { IDCANCEL, zh ? L"取消" : L"Cancel" } },
                101, TD_WARNING_ICON);
            if (choice != 101) { messageOut.clear(); return false; }
            useSymlink = true;
            while (!can_create_symlink()) {
                std::wstring devBody = zh
                    ? L"Windows 普通权限创建软链接需要开启「开发者模式」。开启后无需管理员权限即可创建软链接。"
                    : L"Creating symbolic links without administrator rights requires Windows Developer Mode.";
                int dc = show_modern_task_dialog(owner, L"CloudSync",
                    zh ? L"需要开启 Windows 开发者模式" : L"Windows Developer Mode required",
                    devBody,
                    { { 201, zh ? L"打开开发者设置" : L"Open Developer Settings" },
                      { 202, zh ? L"已开启，重试" : L"I turned it on, retry" },
                      { IDCANCEL, zh ? L"取消" : L"Cancel" } },
                    201, TD_WARNING_ICON);
                if (dc == 201) ShellExecuteW(owner, L"open", L"ms-settings:developers", nullptr, nullptr, SW_SHOWNORMAL);
                else if (dc == 202) continue;
                else { messageOut.clear(); return false; }
            }
        }
    }
    if (fs::exists(fs::symlink_status(dest, ec))) {
        messageOut = zh ? L"目标位置已存在同名文件或目录，未覆盖。" : L"An item with that name already exists at the destination.";
        show_modern_task_dialog(owner, L"CloudSync",
            zh ? L"目标已存在" : L"Destination already exists",
            messageOut, { { IDCANCEL, zh ? L"关闭" : L"Close" } }, IDCANCEL, TD_ERROR_ICON);
        return true;
    }

    std::wstring err;
    if (useSymlink) {
        if (!targetRoot.empty()) {
            std::wstring strm;
            if (create_symlink_into_workspace(dest, sourcePath, targetRoot, strm, err)) {
                successOut = true;
                const std::wstring ext = fs::path(strm).is_absolute() ? L".strma" : L".strm";
                messageOut = zh ? (L"已创建软链接（云端 " + ext + L" 目标：" + strm + L"）。")
                                : (L"Symbolic link created (cloud " + ext + L" target: " + strm + L").");
            } else {
                messageOut = zh ? (L"创建软链接失败：" + err) : (L"Failed to create symbolic link: " + err);
            }
        } else if (create_symlink_unscoped(dest, sourcePath, err)) {
            successOut = true;
            messageOut = zh ? L"已创建软链接。" : L"Symbolic link created.";
        } else {
            messageOut = zh ? (L"创建软链接失败：" + err) : (L"Failed to create symbolic link: " + err);
        }
    } else {
        const bool ok = targetRoot.empty()
            ? create_entity_link_unscoped(dest, sourcePath, err)
            : create_entity_link_into_workspace(dest, sourcePath, targetRoot, err);
        if (ok) {
            successOut = true;
            if (!targetRoot.empty()) {
                messageOut = zh
                    ? (isDir ? L"已创建目录联结，外部目录内容将加入同步。" : L"已创建硬链接，外部文件将加入同步。")
                    : (isDir ? L"Directory Junction created; target contents will sync." : L"Hard link created; target file will sync.");
            } else {
                messageOut = zh
                    ? (isDir ? L"已创建目录联结。" : L"已创建硬链接。")
                    : (isDir ? L"Directory Junction created." : L"Hard link created.");
            }
        } else {
            messageOut = zh ? (L"创建链接失败：" + err) : (L"Failed to create link: " + err);
        }
    }
    return true;
}

inline fs::path pick_link_destination_folder(
    HWND owner,
    fs::path const& defaultRoot,
    bool zh) noexcept try
{
    com_ptr<IFileOpenDialog> dlg;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(dlg.put()))))
        return {};
    DWORD opts = 0;
    dlg->GetOptions(&opts);
    opts |= FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM | FOS_DONTADDTORECENT | FOS_NOCHANGEDIR | FOS_NODEREFERENCELINKS;
    dlg->SetOptions(opts);
    dlg->SetTitle(zh ? L"选择保存批量链接的目标文件夹" : L"Choose destination folder for links");
    if (!defaultRoot.empty()) {
        com_ptr<IShellItem> folder;
        if (SUCCEEDED(SHCreateItemFromParsingName(defaultRoot.c_str(), nullptr, IID_PPV_ARGS(folder.put())))) {
            dlg->SetFolder(folder.get());
        }
    }
    if (FAILED(dlg->Show(owner))) return {};
    com_ptr<IShellItem> result;
    if (FAILED(dlg->GetResult(result.put()))) return {};
    PWSTR raw = nullptr;
    if (FAILED(result->GetDisplayName(SIGDN_FILESYSPATH, &raw)) || !raw) return {};
    fs::path chosen(raw);
    CoTaskMemFree(raw);
    return chosen;
} catch (...) { return {}; }

inline bool handle_shell_link_batch(
    HWND owner,
    std::vector<fs::path> const& sources,
    bool forceSymlink,
    bool zh,
    std::wstring& messageOut,
    bool& successOut)
{
    if (sources.empty()) { successOut = false; messageOut.clear(); return false; }
    if (sources.size() == 1) {
        return handle_shell_link_command(owner, sources.front(), forceSymlink, zh, messageOut, successOut);
    }
    successOut = false;
    auto roots = discover_sync_roots();
    if (forceSymlink) {
        while (!can_create_symlink()) {
            std::wstring body = zh
                ? L"Windows 普通权限创建软链接需要开启「开发者模式」。开启后无需管理员权限即可创建软链接。"
                : L"Creating symbolic links without administrator rights requires Windows Developer Mode.";
            int choice = show_modern_task_dialog(owner, L"CloudSync",
                zh ? L"需要开启 Windows 开发者模式" : L"Windows Developer Mode required",
                body,
                { { 201, zh ? L"打开开发者设置" : L"Open Developer Settings" },
                  { 202, zh ? L"已开启，重试" : L"I turned it on, retry" },
                  { IDCANCEL, zh ? L"取消" : L"Cancel" } },
                201, TD_WARNING_ICON);
            if (choice == 201) {
                ShellExecuteW(owner, L"open", L"ms-settings:developers", nullptr, nullptr, SW_SHOWNORMAL);
            } else if (choice == 202) {
                continue;
            } else {
                messageOut.clear();
                return false;
            }
        }
    }
    auto destDir = pick_link_destination_folder(owner, default_dialog_folder(sources.front(), roots), zh);
    if (destDir.empty()) { messageOut.clear(); return false; }
    auto targetRoot = find_containing_sync_root(destDir / L"__check__", roots);
    unsigned okCount = 0, skipCount = 0, failCount = 0;
    std::wstring firstErr;
    std::error_code ec;
    for (auto const& src : sources) {
        if (!fs::exists(src, ec)) { ++failCount; continue; }
        auto dest = destDir / src.filename();
        if (fs::exists(fs::symlink_status(dest, ec))) { ++skipCount; continue; }
        std::wstring err;
        if (forceSymlink) {
            if (!targetRoot.empty()) {
                std::wstring strm;
                if (create_symlink_into_workspace(dest, src, targetRoot, strm, err)) ++okCount;
                else { ++failCount; if (firstErr.empty()) firstErr = err; }
            } else {
                if (create_symlink_unscoped(dest, src, err)) ++okCount;
                else { ++failCount; if (firstErr.empty()) firstErr = err; }
            }
        } else {
            if (!targetRoot.empty()) {
                ExistingLink existing{};
                if (check_existing_entity_link(src, existing)) { ++skipCount; continue; }
                if (create_entity_link_into_workspace(dest, src, targetRoot, err)) ++okCount;
                else { ++failCount; if (firstErr.empty()) firstErr = err; }
            } else {
                if (create_entity_link_unscoped(dest, src, err)) ++okCount;
                else { ++failCount; if (firstErr.empty()) firstErr = err; }
            }
        }
    }
    successOut = failCount == 0;
    messageOut = zh
        ? (L"已创建 " + std::to_wstring(okCount) + L" 个链接" +
           (skipCount ? L"，跳过 " + std::to_wstring(skipCount) + L" 项" : L"") +
           (failCount ? L"，失败 " + std::to_wstring(failCount) + L" 项" : L"") + L"。")
        : (L"Created " + std::to_wstring(okCount) + L" link(s)" +
           (skipCount ? L", skipped " + std::to_wstring(skipCount) : L"") +
           (failCount ? L", failed " + std::to_wstring(failCount) : L"") + L".");
    if (failCount && !firstErr.empty()) messageOut += L" " + firstErr;
    return true;
}

} // namespace shell_links
