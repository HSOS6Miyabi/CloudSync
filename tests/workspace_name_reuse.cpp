#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include "../windows/workspace_name_reuse.h"
#include "../windows/workspace_name_syntax.h"

#include <atomic>
#include <iterator>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using workspace_reuse::State;
constexpr wchar_t kDisplayName[] = L"WorkspaceDisplayNameV1";
constexpr wchar_t kRetired[] = L"WorkspaceRetiredV1";
constexpr wchar_t kPending[] = L"WorkspaceRetirementPendingV1";
constexpr wchar_t kCredentialMarker[] = L"CredentialFixtureMarker";
constexpr wchar_t kMetadataMarker[] = L"MetadataFixtureMarker";

void require(bool value, char const* message) {
    if (!value) throw std::runtime_error(message);
}

struct Key {
    HKEY value{};
    Key() = default;
    explicit Key(HKEY handle) : value(handle) {}
    Key(Key const&) = delete;
    Key& operator=(Key const&) = delete;
    Key(Key&& other) noexcept : value(other.value) { other.value = nullptr; }
    Key& operator=(Key&& other) noexcept {
        if (this != &other) {
            if (value) RegCloseKey(value);
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }
    ~Key() { if (value) RegCloseKey(value); }
    HKEY get() const { return value; }
};

void set_string(HKEY parent, std::wstring const& id, wchar_t const* name, std::wstring const& value) {
    HKEY raw{};
    auto path = id;
    auto status = RegCreateKeyExW(parent, path.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                                  KEY_SET_VALUE | KEY_QUERY_VALUE, nullptr, &raw, nullptr);
    require(status == ERROR_SUCCESS, "cannot create fixture profile key");
    Key key(raw);
    status = RegSetValueExW(key.get(), name, 0, REG_SZ,
                            reinterpret_cast<BYTE const*>(value.c_str()),
                            static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t)));
    require(status == ERROR_SUCCESS, "cannot write fixture profile value");
}

Key open_profile(HKEY parent, std::wstring const& id) {
    HKEY raw{};
    auto status = RegOpenKeyExW(parent, id.c_str(), 0, KEY_READ, &raw);
    require(status == ERROR_SUCCESS, "cannot open fixture profile key");
    return Key(raw);
}

bool has_value(HKEY key, wchar_t const* name) {
    return RegQueryValueExW(key, name, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS;
}

std::wstring get_string(HKEY key, wchar_t const* name) {
    DWORD type = 0, bytes = 0;
    auto status = RegQueryValueExW(key, name, nullptr, &type, nullptr, &bytes);
    require(status == ERROR_SUCCESS && type == REG_SZ && bytes >= sizeof(wchar_t),
            "fixture REG_SZ value missing or malformed");
    std::vector<wchar_t> buffer(bytes / sizeof(wchar_t) + 1, L'\0');
    status = RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(buffer.data()), &bytes);
    require(status == ERROR_SUCCESS && type == REG_SZ, "cannot read fixture REG_SZ value");
    return std::wstring(buffer.data());
}

DWORD value_count(HKEY key) {
    DWORD count = 0;
    require(RegQueryInfoKeyW(key, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                             &count, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS,
            "cannot inspect fixture profile values");
    return count;
}

DWORD subkey_count(HKEY parent) {
    DWORD count = 0;
    require(RegQueryInfoKeyW(parent, nullptr, nullptr, nullptr, &count, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS,
            "cannot inspect fixture profiles");
    return count;
}

struct Fixture {
    std::wstring path;
    Key root;
    Key profiles;

    Fixture() {
        static std::atomic<unsigned long> sequence{0};
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            path = L"CloudSyncWorkspaceNameReuseTest-" + std::to_wstring(GetCurrentProcessId()) + L"-" +
                   std::to_wstring(GetTickCount64()) + L"-" + std::to_wstring(sequence.fetch_add(1));
            HKEY raw{};
            DWORD disposition = 0;
            auto status = RegCreateKeyExW(HKEY_CURRENT_USER, path.c_str(), 0, nullptr, REG_OPTION_VOLATILE,
                                          KEY_READ | KEY_WRITE, nullptr, &raw, &disposition);
            require(status == ERROR_SUCCESS, "cannot create isolated volatile HKCU fixture");
            if (disposition != REG_CREATED_NEW_KEY) {
                RegCloseKey(raw);
                continue;
            }
            root = Key(raw);
            status = RegCreateKeyExW(root.get(), L"Profiles", 0, nullptr, REG_OPTION_VOLATILE,
                                     KEY_READ | KEY_WRITE, nullptr, &raw, nullptr);
            require(status == ERROR_SUCCESS, "cannot create volatile Profiles fixture");
            profiles = Key(raw);
            return;
        }
        throw std::runtime_error("cannot allocate unique volatile HKCU fixture");
    }

    Fixture(Fixture const&) = delete;
    Fixture& operator=(Fixture const&) = delete;
    ~Fixture() {
        profiles = Key{};
        root = Key{};
        if (!path.empty()) {
            RegDeleteTreeW(HKEY_CURRENT_USER, path.c_str());
            RegDeleteKeyW(HKEY_CURRENT_USER, path.c_str());
        }
    }

    HKEY parent() const { return profiles.get(); }
};

using QueryMap = std::map<std::wstring, State>;
auto make_query(QueryMap const& states) {
    return [&states](std::wstring const& id) {
        auto found = states.find(id);
        return found == states.end() ? State::unregistered : found->second;
    };
}

template<class Query>
void expect_rejected(HKEY parent, std::wstring const& old_name, Query const& query, char const* message) {
    bool threw = false;
    try { (void)workspace_reuse::reserve(parent, old_name, query); }
    catch (...) { threw = true; }
    require(threw, message);
}

void require_fresh_profile(HKEY parent, std::wstring const& id, std::wstring const& label) {
    require(id != L"default" && workspace_name_ui::valid_syntax(id), "reservation returned invalid profile id");
    for (wchar_t c : id) {
        require((c >= L'a' && c <= L'z') || (c >= L'0' && c <= L'9') || c == L'-',
                "reservation id is not lowercase ASCII syntax");
    }
    auto key = open_profile(parent, id);
    require(value_count(key.get()) == 1, "reserved profile must contain only the display-name value");
    require(get_string(key.get(), kDisplayName) == label, "reserved profile display name mismatch");
    require(!has_value(key.get(), kRetired) && !has_value(key.get(), kPending) &&
            !has_value(key.get(), kCredentialMarker) && !has_value(key.get(), kMetadataMarker),
            "reserved profile copied retirement or other old metadata");
}

void require_named_profiles_retired(HKEY parent, std::wstring const& label, QueryMap const& states) {
    DWORD count = 0;
    require(RegQueryInfoKeyW(parent, nullptr, nullptr, nullptr, &count, nullptr, nullptr,
                             nullptr, nullptr, nullptr, nullptr, nullptr) == ERROR_SUCCESS,
            "cannot enumerate fixture profile count");
    unsigned matched = 0;
    for (DWORD i = 0; i < count; ++i) {
        wchar_t name[256]{};
        DWORD chars = static_cast<DWORD>(std::size(name));
        auto status = RegEnumKeyExW(parent, i, name, &chars, nullptr, nullptr, nullptr, nullptr);
        require(status == ERROR_SUCCESS, "cannot enumerate fixture profile");
        auto key = open_profile(parent, std::wstring(name, chars));
        if (!has_value(key.get(), kDisplayName) || get_string(key.get(), kDisplayName) != label) continue;
        ++matched;
        auto found = states.find(std::wstring(name, chars));
        require(has_value(key.get(), kRetired) && get_string(key.get(), kRetired) == L"1" &&
                !has_value(key.get(), kPending) && found != states.end() && found->second == State::retired,
                "same-name profile is not marked retired in registry and backend");
    }
    require(matched != 0, "expected display-name profiles were not found");
}

void test_reuse_twice_and_metadata() {
    Fixture fixture;
    set_string(fixture.parent(), L"foo", kRetired, L"1");
    set_string(fixture.parent(), L"foo", kCredentialMarker, L"synthetic-non-secret-marker");
    set_string(fixture.parent(), L"foo", kMetadataMarker, L"preserve-this-value");
    QueryMap states{{L"foo", State::retired}};
    auto query = make_query(states);

    auto first = workspace_reuse::reserve(fixture.parent(), L"foo", query);
    require(first != L"foo", "first reservation reused old profile id");
    require_fresh_profile(fixture.parent(), first, L"foo");
    require(query(first) == State::unregistered, "first reservation is registered in backend");
    require(workspace_reuse::label(fixture.parent(), first) == L"foo", "label did not read reserved display name");
    require(workspace_reuse::label(fixture.parent(), L"foo") == L"foo", "legacy id label did not fall back to id");
    require(workspace_reuse::label(fixture.parent(), L"missing") == L"missing", "missing label did not fall back to id");

    auto old = open_profile(fixture.parent(), L"foo");
    require(!has_value(old.get(), kDisplayName) && get_string(old.get(), kRetired) == L"1" &&
            get_string(old.get(), kCredentialMarker) == L"synthetic-non-secret-marker" &&
            get_string(old.get(), kMetadataMarker) == L"preserve-this-value" && !has_value(old.get(), kPending),
            "first reservation changed old profile metadata");
    old = Key{};

    expect_rejected(fixture.parent(), L"foo", query, "unfinished setup allowed duplicate");
    set_string(fixture.parent(), first, kRetired, L"1");
    expect_rejected(fixture.parent(), L"foo", query, "unconfirmed retirement allowed duplicate");
    states[first] = State::retired;
    require_named_profiles_retired(fixture.parent(), L"foo", states);
    auto second = workspace_reuse::reserve(fixture.parent(), L"foo", query);
    require(second != first && second != L"foo", "second reservation did not choose a fresh id");
    require_fresh_profile(fixture.parent(), second, L"foo");
    require(query(second) == State::unregistered, "second reservation is registered in backend");
    require(workspace_name_ui::valid_syntax(std::wstring(64, L'a')) &&
            !workspace_name_ui::valid_syntax(std::wstring(65, L'a')),
            "64-character workspace id syntax boundary changed");
}

void test_rejections() {
    {
        Fixture fixture;
        set_string(fixture.parent(), L"foo", kRetired, L"1");
        set_string(fixture.parent(), L"bar", kDisplayName, L"foo");
        QueryMap states{{L"foo", State::retired}, {L"bar", State::active}};
        auto query = make_query(states);
        auto before = subkey_count(fixture.parent());
        expect_rejected(fixture.parent(), L"foo", query, "duplicate display name was accepted");
        require(subkey_count(fixture.parent()) == before, "duplicate refusal left a reservation behind");
    }
    for (auto status : {State::pending, State::unknown}) {
        Fixture fixture;
        set_string(fixture.parent(), L"foo", kRetired, L"1");
        if (status == State::pending) set_string(fixture.parent(), L"foo", kPending, L"1");
        QueryMap states{{L"foo", status}};
        auto query = make_query(states);
        expect_rejected(fixture.parent(), L"foo", query,
                        "pending or unknown backend state was accepted");
        require(subkey_count(fixture.parent()) == 1, "pending or unknown refusal left a reservation behind");
    }
    {
        Fixture fixture;
        set_string(fixture.parent(), L"default", kRetired, L"1");
        QueryMap states{{L"default", State::retired}};
        auto query = make_query(states);
        expect_rejected(fixture.parent(), L"default", query, "default profile id was accepted");
        require(subkey_count(fixture.parent()) == 1, "default refusal left a reservation behind");
    }
}

void test_64_character_display_name() {
    Fixture fixture;
    std::wstring old_id(64, L'x');
    set_string(fixture.parent(), old_id, kRetired, L"1");
    QueryMap states{{old_id, State::retired}};
    auto id = workspace_reuse::reserve(fixture.parent(), old_id, make_query(states));
    require_fresh_profile(fixture.parent(), id, old_id);
    require(workspace_reuse::label(fixture.parent(), id).size() == 64, "64-character id label was truncated");
}
}

int main() {
    try {
        test_reuse_twice_and_metadata();
        test_rejections();
        test_64_character_display_name();
        std::cout << "PASS: workspace name reuse registry contract\n";
        return 0;
    } catch (std::exception const& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
