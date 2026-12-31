// Test-only sibling for CloudSyncRecoveryUiTest. No account or network access.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

int wmain(int argc, wchar_t** argv) {
    namespace fs = std::filesystem;
    if (argc < 2) return 90;
    if (std::wstring_view(argv[1]) == L"--worker") {
        // The test owns and terminates us. Also bound an orphan's lifetime.
        Sleep(45000);
        return 92;
    }
    if (std::wstring_view(argv[1]) != L"server") return 90;
    fs::path state, root;
    for (int i = 2; i + 1 < argc; ++i) {
        if (std::wstring_view(argv[i]) == L"--state") state = argv[i + 1];
        if (std::wstring_view(argv[i]) == L"--root") root = argv[i + 1];
    }
    if (!state.is_absolute() || state.filename() != L"media-state" ||
        root.filename() != L"media-root" || root.parent_path() != state.parent_path() ||
        !fs::is_directory(root) || !fs::is_regular_file(state / L"fixture.json")) return 90;
    const auto counter = state / L"fake-launch-count.txt";
    unsigned count{};
    if (fs::exists(counter)) {
        std::ifstream input(counter);
        if (!(input >> count)) return 91;
    }
    std::ofstream output(counter, std::ios::trunc);
    output << ++count << '\n';
    output.close();
    if (!output) return 91;
    return count == 1 ? 81 : count == 2 ? 82 : 83;
}
