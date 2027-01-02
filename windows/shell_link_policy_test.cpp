// Repo-native, synthetic-only shell-link policy checks. No registry, filesystem
// access, COM, desktop interaction, Developer Mode or link creation is required.
#include "shell_link_policy.h"
#include <iostream>
#include <iterator>
#include <string_view>

int main() {
    using namespace shell_links;
    fs::path const base = LR"(X:\ShellLinkPolicyFixture)";
    auto const a = base / L"sync-A";
    auto const second = base / L"sync-B";
    auto const outside = base / L"sync-A-sibling";
    std::vector<fs::path> const roots{a, second};
    int total = 0, failed = 0;
    auto check = [&](char const* name, bool ok) {
        ++total;
        if (!ok) ++failed;
        std::cout << (ok ? "PASS " : "FAIL ") << name << '\n';
    };

    // Same 12 pure discovery/default-dialog cases previously exercised in an
    // independent extracted-function harness; now use the production header.
    check("inside-first", find_containing_sync_root(a / L"sub" / L"a.bin", roots) == a);
    check("inside-second", find_containing_sync_root(second / L"sub" / L"b.bin", roots) == second);
    check("sibling-prefix-is-not-root", find_containing_sync_root(outside / L"x.bin", roots).empty());
    check("lexical-parent-exits-root", find_containing_sync_root(a / L".." / L"x.bin", roots).empty());
    check("root-itself-is-not-child", find_containing_sync_root(a, roots).empty());
    check("case-insensitive-child", find_containing_sync_root(base / L"SYNC-A" / L"sub" / L"a.bin", roots) == a);
    check("extended-prefix-child", find_containing_sync_root(fs::path(L"\\\\?\\" + a.wstring()) / L"sub" / L"a.bin", roots) == a);
    check("dialog-inside-uses-source-parent", default_dialog_folder(second / L"sub" / L"b.bin", roots) == second / L"sub");
    check("dialog-outside-uses-first-root", default_dialog_folder(outside / L"x.bin", roots) == a);
    check("dialog-no-roots-uses-source-parent", default_dialog_folder(outside / L"x.bin", {}) == outside);
    check("batch-destination-inside-root", find_containing_sync_root(second / L"__check__", roots) == second);
    check("batch-destination-outside-root", find_containing_sync_root(outside / L"__check__", roots).empty());
    int const repeated = total;

    // New coverage: the registry adapter uses these exact key/value constants;
    // test only synthetic read statuses, values and directory qualification.
    check("default-profile-key", std::wstring_view(kDesktopKey) == LR"(Software\CloudSync\Desktop)");
    check("named-profile-key", std::wstring_view(kProfilesKey) == LR"(Software\CloudSync\Desktop\Profiles)");
    check("root-values-in-order", std::size(kProfileRootValueNames) == 2 &&
        std::wstring_view(kProfileRootValueNames[0]) == L"Root" && std::wstring_view(kProfileRootValueNames[1]) == L"RegisteredRoot");
    check("exact-retired-marker", profile_is_retired(true, L"1"));
    check("read-failure-is-not-retired", !profile_is_retired(false, L"1"));
    check("unset-marker-is-not-retired", !profile_is_retired(true, L""));
    check("non-retired-marker", !profile_is_retired(true, L"0"));
    check("retired-marker-is-not-coerced", !profile_is_retired(true, L"01") && !profile_is_retired(true, L"1 "));

    std::vector<fs::path> discovered;
    auto const invalid = base / L"not-a-directory";
    unsigned inspected = 0;
    auto fakeDirectory = [&](fs::path const& p) { ++inspected; return p != invalid; };
    append_profile_root(discovered, false, a.c_str(), fakeDirectory);
    append_profile_root(discovered, true, L"", fakeDirectory);
    check("failed-and-empty-values-do-not-probe", discovered.empty() && inspected == 0);
    append_profile_root(discovered, true, invalid.c_str(), fakeDirectory);
    check("non-directory-value-is-rejected", discovered.empty() && inspected == 1);
    append_profile_root(discovered, true, a.c_str(), fakeDirectory);
    check("valid-root-keeps-original-spelling", discovered.size() == 1 && discovered.front() == a && inspected == 2);
    fs::path const duplicate = base / L"SYNC-A" / L"";
    append_profile_root(discovered, true, duplicate.c_str(), fakeDirectory);
    check("case-and-trailing-separator-dedup", discovered.size() == 1 && discovered.front() == a && inspected == 3);
    fs::path const extended = L"\\\\?\\" + a.wstring();
    append_profile_root(discovered, true, extended.c_str(), fakeDirectory);
    check("extended-prefix-dedup", discovered.size() == 1 && inspected == 4);
    append_profile_root(discovered, true, second.c_str(), fakeDirectory);
    append_profile_root(discovered, true, outside.c_str(), fakeDirectory);
    check("distinct-roots-retain-discovery-order", discovered == std::vector<fs::path>{a, second, outside} && inspected == 6);
    check("default-folder-respects-discovery-order", default_dialog_folder(base / L"outside.bin", discovered) == a);
    check("registered-root-boundary", find_containing_sync_root(outside / L"file.bin", discovered) == outside);

    // The formatting helper receives already-normalized values from the actual
    // filesystem boundary in shell_links.h. Here all values are synthetic.
    auto const dir = a / L"Video";
    check("strm-parent-relative", format_strm_target_from_normalized(dir / L"clip.mp4", a, dir) == L"clip.mp4");
    check("strm-root-relative", format_strm_target_from_normalized(a / L"Music" / L"audio.flac", a, dir) == L"/Music/audio.flac");
    check("strm-root-itself", format_strm_target_from_normalized(a, a, dir) == L"/");
    check("strma-outside-root", format_strm_target_from_normalized(outside / L"clip.mp4", a, dir) == (outside / L"clip.mp4").native());
    fs::path const outsideExtended = L"\\\\?\\" + (outside / L"clip.mp4").wstring();
    check("strma-external-prefix-stripped", format_strm_target_from_normalized(outsideExtended, a, dir) == (outside / L"clip.mp4").native());
    check("strm-target-parent-is-root-relative", format_strm_target_from_normalized(dir, a, dir) == L"/Video");
    check("strm-relative-case-insensitive", format_strm_target_from_normalized(base / L"SYNC-A" / L"video" / L"c.mp4", a, dir) == L"c.mp4");
    fs::path const uncRoot = LR"(\\server\share\root)";
    fs::path const uncTarget = LR"(\\?\UNC\server\share\root\Video\clip.mp4)";
    check("strm-extended-unc-parent-relative", format_strm_target_from_normalized(uncTarget, uncRoot, uncRoot / L"Video") == L"clip.mp4");

    std::cout << total - failed << '/' << total << " passed (" << repeated << " persistent prior path cases, "
              << total - repeated << " additional profile/format cases)\n";
    return failed ? 1 : 0;
}