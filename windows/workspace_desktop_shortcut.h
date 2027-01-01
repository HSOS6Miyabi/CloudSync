#pragma once

#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <propkey.h>
#include <filesystem>
#include <string>
#include <vector>
#include <cstring>
#include "workspace_name_syntax.h"

namespace workspace_desktop_shortcut {
namespace fs = std::filesystem;
// Native local COM owner keeps WinRT's Microsoft/Windows namespace imports
// unambiguous; the shortcut implementation needs only QI and final Release.
template<class Interface>
class ComPtr {
public:
    ComPtr() noexcept = default;
    ComPtr(ComPtr const&) = delete;
    ComPtr& operator=(ComPtr const&) = delete;
    ~ComPtr(){ if(pointer_) pointer_->Release(); }
    Interface* Get() const noexcept { return pointer_; }
    Interface* operator->() const noexcept { return pointer_; }
    Interface** GetAddressOf() noexcept { return &pointer_; }
    template<class Other>
    HRESULT As(ComPtr<Other>* output) const noexcept {
        if(!pointer_||!output||output->Get())return E_POINTER;
        return pointer_->QueryInterface(__uuidof(Other),reinterpret_cast<void**>(output->GetAddressOf()));
    }
private:
    Interface* pointer_=nullptr;
};

// Per-user, per-generation binding. The link is never a sync-root identity or
// a source of configuration/credentials; it just opens an existing workspace.
inline constexpr wchar_t app_id[] = L"CloudSync.Desktop";
inline constexpr wchar_t ownership_key[] = L"\\WorkspaceDesktopShortcutsV1";
struct handle {
    HANDLE value = INVALID_HANDLE_VALUE;
    ~handle() { if (value != INVALID_HANDLE_VALUE) CloseHandle(value); }
    handle() = default;
    handle(handle const&) = delete;
    handle& operator=(handle const&) = delete;
};
struct regkey {
    HKEY value{};
    ~regkey() { if (value) RegCloseKey(value); }
};
struct com_apartment {
    HRESULT result = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    ~com_apartment() { if (SUCCEEDED(result)) CoUninitialize(); }
    bool usable() const noexcept { return SUCCEEDED(result) || result == RPC_E_CHANGED_MODE; }
};
inline fs::path desktop() {
    PWSTR raw{};
    if (FAILED(SHGetKnownFolderPath(FOLDERID_Desktop, KF_FLAG_DEFAULT, nullptr, &raw)) || !raw)
        return {};
    struct release { PWSTR p; ~release(){ CoTaskMemFree(p); } } owner{raw};
    return fs::path(raw);
}
inline bool valid_generation(std::wstring_view generation) noexcept {
    if (generation.size() != 32) return false;
    for (auto c : generation)
        if (!(c >= L'0' && c <= L'9') && !(c >= L'a' && c <= L'f')) return false;
    return true;
}
inline std::wstring arguments(std::wstring const& id, std::wstring const& generation) {
    return L"--profile \"" + id + L"\" --workspace-entry " + generation;
}
inline std::wstring registry_path(std::wstring const& settings) {
    return settings + ownership_key;
}

// Serialize the real Shell Link in memory, before touching the Desktop. The
// only name creation is CREATE_NEW, so even a concurrent same-name user file
// cannot be overwritten. No elevation, shell execution or target resolution.
inline std::vector<unsigned char> link_bytes(std::wstring const& id, fs::path const& exe,
                                             std::wstring const& generation) {
    ComPtr<IShellLinkW> link;
    if (FAILED(CoCreateInstance(__uuidof(ShellLink), nullptr, CLSCTX_INPROC_SERVER,
                               IID_PPV_ARGS(link.GetAddressOf())))) return {};
    auto args = arguments(id, generation);
    if (FAILED(link->SetPath(exe.c_str())) ||
        FAILED(link->SetArguments(args.c_str())) ||
        FAILED(link->SetWorkingDirectory(exe.parent_path().c_str())) ||
        FAILED(link->SetIconLocation(exe.c_str(), 0)) ||
        FAILED(link->SetDescription(L"CloudSync workspace"))) return {};
    ComPtr<IPropertyStore> properties;
    if (FAILED(link.As(&properties))) return {};
    PROPVARIANT value{};
    value.vt = VT_LPWSTR;
    value.pwszVal = const_cast<PWSTR>(app_id);
    if (FAILED(properties->SetValue(PKEY_AppUserModel_ID, value)) ||
        FAILED(properties->Commit())) return {};
    ComPtr<IPersistStream> persist;
    ComPtr<IStream> stream;
    if (FAILED(link.As(&persist)) ||
        FAILED(CreateStreamOnHGlobal(nullptr, TRUE, stream.GetAddressOf())) ||
        FAILED(persist->Save(stream.Get(), TRUE))) return {};
    STATSTG stat{};
    if (FAILED(stream->Stat(&stat, STATFLAG_NONAME)) || !stat.cbSize.QuadPart ||
        stat.cbSize.QuadPart > 65536) return {};
    LARGE_INTEGER zero{};
    if (FAILED(stream->Seek(zero, STREAM_SEEK_SET, nullptr))) return {};
    std::vector<unsigned char> bytes(static_cast<size_t>(stat.cbSize.QuadPart));
    ULONG read{};
    if (FAILED(stream->Read(bytes.data(), static_cast<ULONG>(bytes.size()), &read)) ||
        read != bytes.size()) return {};
    return bytes;
}

inline bool ordinary_identity(HANDLE file, FILE_ID_INFO& id) noexcept {
    FILE_ATTRIBUTE_TAG_INFO tag{};
    return GetFileInformationByHandleEx(file, FileAttributeTagInfo, &tag, sizeof(tag)) &&
        !(tag.FileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
        GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id));
}
inline bool same_identity(FILE_ID_INFO const& a, FILE_ID_INFO const& b) noexcept {
    return a.VolumeSerialNumber == b.VolumeSerialNumber &&
        std::memcmp(a.FileId.Identifier, b.FileId.Identifier, sizeof(a.FileId.Identifier)) == 0;
}
inline bool exact_bytes(HANDLE h, unsigned char const* bytes, size_t size) {
    LARGE_INTEGER n{}, zero{};
    if (!GetFileSizeEx(h, &n) || n.QuadPart < 0 || static_cast<unsigned long long>(n.QuadPart) != size ||
        !SetFilePointerEx(h, zero, nullptr, FILE_BEGIN)) return false;
    std::vector<unsigned char> actual(size);
    DWORD got{};
    return ReadFile(h, actual.data(), static_cast<DWORD>(actual.size()), &got, nullptr) &&
        got == size && std::memcmp(actual.data(), bytes, size) == 0;
}
inline bool discard_owned(HANDLE h) noexcept {
    FILE_DISPOSITION_INFO remove{TRUE};
    return SetFileInformationByHandle(h, FileDispositionInfo, &remove, sizeof(remove)) != FALSE;
}
inline std::vector<unsigned char> owned_record(HKEY key, std::wstring const& id) {
    DWORD size{}, type{};
    if (RegQueryValueExW(key, id.c_str(), nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size <= sizeof(FILE_ID_INFO) || size > sizeof(FILE_ID_INFO) + 65536)
        return {};
    std::vector<unsigned char> result(size);
    if (RegQueryValueExW(key, id.c_str(), nullptr, &type, result.data(), &size) != ERROR_SUCCESS ||
        type != REG_BINARY || size != result.size()) return {};
    return result;
}

// Caller owns the workspace lifecycle (ordinary per-profile instance, or
// retirement). A valid record is a one-time creation marker, not permission to
// recreate a link a person removed. Preserve the record if cleanup is blocked.
inline void create_best_effort(std::wstring const& settings, std::wstring const& id,
                               std::wstring const& label, fs::path const& exe,
                               std::wstring const& generation) noexcept {
    try {
        if (!workspace_name_ui::valid_syntax(id) || !valid_generation(generation) || !exe.is_absolute()) return;
        const auto ownership = id + L"." + generation;
        auto dir = desktop();
        if (dir.empty() || !dir.is_absolute()) return;
        regkey key;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, registry_path(settings).c_str(), 0, nullptr, 0,
                           KEY_QUERY_VALUE | KEY_SET_VALUE, nullptr, &key.value, nullptr)
            != ERROR_SUCCESS) return;
        // Also refuse malformed/unknown records, rather than overwrite them.
        auto existing = RegQueryValueExW(key.value, ownership.c_str(), nullptr, nullptr, nullptr, nullptr);
        if (existing != ERROR_FILE_NOT_FOUND) return;
        com_apartment com;
        if (!com.usable()) return;
        auto bytes = link_bytes(id, exe, generation);
        if (bytes.empty()) return;
        auto name = workspace_name_ui::valid_syntax(label) ? label : id;
        const auto prefix = L"CloudSync - " + name;
        for (unsigned attempt = 0; attempt < 16; ++attempt) {
            std::wstring suffix;
            if (attempt) suffix = L" [" + id + (attempt > 1 ? L"-" + std::to_wstring(attempt) : L"") + L"]";
            auto path = dir / (prefix + suffix + L".lnk");
            handle file;
            file.value = CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE | DELETE,
                                     0, nullptr, CREATE_NEW,
                                     FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (file.value == INVALID_HANDLE_VALUE) {
                auto error = GetLastError();
                if (error == ERROR_FILE_EXISTS || error == ERROR_ALREADY_EXISTS) continue;
                return; // security software, permissions, unavailable Desktop: silent
            }
            FILE_ID_INFO identity{};
            DWORD written{};
            if (!ordinary_identity(file.value, identity) ||
                !WriteFile(file.value, bytes.data(), static_cast<DWORD>(bytes.size()), &written, nullptr) ||
                written != bytes.size() || !FlushFileBuffers(file.value) ||
                !exact_bytes(file.value, bytes.data(), bytes.size())) {
                discard_owned(file.value);
                return;
            }
            std::vector<unsigned char> record(sizeof(identity) + bytes.size());
            std::memcpy(record.data(), &identity, sizeof(identity));
            std::memcpy(record.data() + sizeof(identity), bytes.data(), bytes.size());
            if (RegSetValueExW(key.value, ownership.c_str(), 0, REG_BINARY, record.data(),
                               static_cast<DWORD>(record.size())) != ERROR_SUCCESS)
                discard_owned(file.value);
            return;
        }
    } catch (...) { /* A shortcut is never a failed workspace operation. */ }
}

// Only the exact ordinary file registered at creation can be removed. File
// identity plus serialized bytes are checked through the SAME open handle
// used for deletion. File name changes within this Desktop are harmless; copied
// replacement links, user-edited links and all redirected/reparse entries are
// deliberately left untouched. No following target, DeleteFile-by-path or
// recursive deletion. Never scan the Public Desktop or another user's profile.
inline void remove_best_effort(std::wstring const& settings, std::wstring const& id,
                               std::wstring const& generation) noexcept {
    try {
        if (!workspace_name_ui::valid_syntax(id) || !valid_generation(generation)) return;
        const auto ownership = id + L"." + generation;
        auto dir = desktop();
        if (dir.empty() || !dir.is_absolute()) return;
        regkey key;
        if (RegOpenKeyExW(HKEY_CURRENT_USER, registry_path(settings).c_str(), 0,
                          KEY_QUERY_VALUE | KEY_SET_VALUE, &key.value) != ERROR_SUCCESS) return;
        auto record = owned_record(key.value, ownership);
        if (record.empty()) return;
        FILE_ID_INFO expected{};
        std::memcpy(&expected, record.data(), sizeof(expected));
        std::error_code ec;
        for (fs::directory_iterator it(dir, ec), end; it != end && !ec; it.increment(ec)) {
            auto path = it->path();
            if (_wcsicmp(path.extension().c_str(), L".lnk") != 0) continue;
            handle file;
            file.value = CreateFileW(path.c_str(), GENERIC_READ | DELETE,
                                     FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                                     FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if (file.value == INVALID_HANDLE_VALUE) continue;
            FILE_ID_INFO actual{};
            if (!ordinary_identity(file.value, actual) || !same_identity(actual, expected)) continue;
            // Hard links are user data too. Only an otherwise-unshared shell link
            // is eligible; an attacker/user cannot replace it by path meanwhile.
            BY_HANDLE_FILE_INFORMATION info{};
            if (GetFileInformationByHandle(file.value, &info) && info.nNumberOfLinks == 1 &&
                exact_bytes(file.value, record.data() + sizeof(expected), record.size() - sizeof(expected)) &&
                discard_owned(file.value))
                RegDeleteValueW(key.value, ownership.c_str());
            return;
        }
    } catch (...) { /* Retirement is already successful, no UI. */ }
}
}
