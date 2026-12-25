#include "shell_generation_path.h"
#include <cassert>
#include <filesystem>
#include <string>

int main() {
    namespace fs = std::filesystem;
    using cloudsync::shell_generation::desktop_from_module;
    const fs::path root = LR"(C:\owned fixture\CloudSync)";
    const fs::path old_desktop = root / L"CloudSyncDesktop.exe";
    const auto good = root / L"shell-generations" / std::wstring(64, L'a');
    assert(desktop_from_module(root / L"CloudSyncShell.dll") == old_desktop);
    assert(desktop_from_module(root / L"CloudSyncShellHost.exe") == old_desktop);
    assert(desktop_from_module(good / L"CloudSyncShell.dll") == old_desktop);
    assert(desktop_from_module(good / L"CloudSyncShellHost.exe") == old_desktop);
    const auto short_hash = root / L"shell-generations" / std::wstring(63, L'a');
    assert(desktop_from_module(short_hash / L"CloudSyncShell.dll") == short_hash / L"CloudSyncDesktop.exe");
    const auto upper_hash = root / L"shell-generations" / std::wstring(64, L'A');
    assert(desktop_from_module(upper_hash / L"CloudSyncShell.dll") == upper_hash / L"CloudSyncDesktop.exe");
    const auto wrong_parent = root / L"unrelated" / std::wstring(64, L'a');
    assert(desktop_from_module(wrong_parent / L"CloudSyncShell.dll") == wrong_parent / L"CloudSyncDesktop.exe");
    assert(desktop_from_module(good / L"unrelated.dll") == good / L"CloudSyncDesktop.exe");
}
