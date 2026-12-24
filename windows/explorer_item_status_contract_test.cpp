// Standalone compile-time fixture; deliberately not connected to CMake or Explorer.
#include "explorer_item_status_contract.h"

using namespace cloudsync::explorer_item_status;
using E = evidence;
using A = action;
using L = language;

constexpr verified_scope owned{
    provider_kind::cloud_files, root_binding::owned_and_registered,
    item_binding::verified_owned_item};
constexpr app_facts all_present{E::present, E::present, E::present};
constexpr app_facts clean{E::absent, E::absent, E::absent};
constexpr bool expect(
    verified_scope scope, app_facts facts, L locale, A op,
    unsigned icon = 0, std::wstring_view text = {}) {
    const auto result = resolve(scope, facts, locale);
    return result.operation == op && result.icon_resource_id == icon && result.text == text;
}

static_assert(expect(owned, all_present, L::english, A::show_own_badge, 232, L"Sync failed"));
static_assert(expect(owned, all_present, L::simplified_chinese, A::show_own_badge, 232, L"同步失败"));
static_assert(expect(owned, {E::present, E::unknown, E::unknown}, L::english, A::show_own_badge, 232, L"Sync failed"));
static_assert(expect(owned, {E::absent, E::present, E::present}, L::english, A::show_own_badge, 233, L"Sync conflict"));
static_assert(expect(owned, {E::absent, E::present, E::unknown}, L::simplified_chinese, A::show_own_badge, 233, L"同步冲突"));
static_assert(expect(owned, {E::absent, E::absent, E::present}, L::english, A::show_own_badge, 231, L"Excluded from sync"));
static_assert(expect(owned, {E::absent, E::absent, E::present}, L::simplified_chinese, A::show_own_badge, 231, L"已排除同步"));
static_assert(expect(owned, clean, L::english, A::clear_own_badge));
static_assert(expect(owned, {}, L::english, A::no_change));
static_assert(expect(owned, {E::unknown, E::present, E::present}, L::english, A::no_change));
static_assert(expect(owned, {E::absent, E::unknown, E::present}, L::english, A::no_change));
static_assert(expect(owned, {E::absent, E::absent, E::unknown}, L::english, A::no_change));
static_assert(expect(owned, {static_cast<E>(255), E::present, E::present}, L::english, A::no_change));
static_assert(expect({}, clean, L::english, A::no_change));
static_assert(expect({}, all_present, L::english, A::no_change));
static_assert(expect({provider_kind::cloud_files, root_binding::unknown, item_binding::verified_owned_item},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::cloud_files, root_binding::different_provider, item_binding::verified_owned_item},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::cloud_files, root_binding::owned_and_registered, item_binding::unknown},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::cloud_files, root_binding::owned_and_registered, item_binding::outside_root},
    clean, L::english, A::no_change));
static_assert(expect({provider_kind::cloud_files, root_binding::owned_and_registered, item_binding::ordinary_path},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::local_file, root_binding::owned_and_registered, item_binding::verified_owned_item},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::winfsp, root_binding::owned_and_registered, item_binding::verified_owned_item},
    all_present, L::english, A::no_change));
static_assert(expect({provider_kind::other, root_binding::owned_and_registered, item_binding::verified_owned_item},
    all_present, L::english, A::no_change));

int main() {}
