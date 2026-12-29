// Standalone x64 MSVC C++20 contract test for Joint V3 Desktop route,
// lifecycle phase classification, HOLD rules, and Default-Plus-agnostic final
// projection vector validation. Zero COM/WinRT/WinUI/OS side effects.
#include "explorer_joint_v3_desktop_route.h"
#include <array>
#include <cassert>

using namespace explorer_joint_v3_desktop_route;

namespace {

constexpr OwnerFacts make_base_facts() noexcept {
    OwnerFacts f{};
    f.exact_companion_pair = true;
    f.valid_state_and_root = true;
    f.credential_bound = true;
    f.live_v3_qualified = true;
    f.live_v2_or_legacy_detected = false;
    f.has_uncertain_items = false;
    f.has_stored_generation = true;
    f.has_owner_epoch = true;
    f.generation_matches_live = true;
    f.root_physical_matches_live = true;
    return f;
}

// 1. Exact CLI JSON lifecycle_phase string parsing
static_assert(parse_lifecycle_phase(L"uninitialized") == LifecyclePhase::uninitialized);
static_assert(parse_lifecycle_phase(L"active") == LifecyclePhase::active);
static_assert(parse_lifecycle_phase(L"stopped_rearm_eligible") == LifecyclePhase::stopped_rearm_eligible);
static_assert(parse_lifecycle_phase(L"retired_rejoin_eligible") == LifecyclePhase::retired_rejoin_eligible);
static_assert(parse_lifecycle_phase(L"held_uncertain") == LifecyclePhase::held_uncertain);
static_assert(parse_lifecycle_phase(L"held_wrong_root") == LifecyclePhase::held_wrong_root);
static_assert(parse_lifecycle_phase(L"held_stale_generation") == LifecyclePhase::held_stale_generation);
static_assert(parse_lifecycle_phase(L"held_v2_no_auto_upgrade") == LifecyclePhase::held_v2_no_auto_upgrade);
static_assert(parse_lifecycle_phase(L"") == LifecyclePhase::unavailable);
static_assert(parse_lifecycle_phase(L"Active") == LifecyclePhase::unavailable);
static_assert(parse_lifecycle_phase(L"unknown_phase") == LifecyclePhase::unavailable);

// 2. Uninitialized: only create admitted; never adopts already-live V3 or V2
constexpr auto uninit_facts = []() constexpr {
    auto f = make_base_facts();
    f.credential_bound = false;
    f.live_v3_qualified = false;
    f.has_stored_generation = false;
    f.has_owner_epoch = false;
    f.generation_matches_live = false;
    f.root_physical_matches_live = false;
    return f;
}();
constexpr auto d_uninit = classify(uninit_facts, L"uninitialized");
static_assert(d_uninit.phase == LifecyclePhase::uninitialized);
static_assert(!d_uninit.is_hold);
static_assert(d_uninit.allow_create);
static_assert(!d_uninit.allow_join && !d_uninit.allow_stop && !d_uninit.allow_rearm &&
              !d_uninit.allow_retire && !d_uninit.allow_rejoin);
static_assert(!d_uninit.auto_upgrade_v2_permitted && !d_uninit.implicit_restart_permitted);

constexpr auto d_uninit_with_live_v3 = []() constexpr {
    auto f = uninit_facts;
    f.live_v3_qualified = true;
    return classify(f, L"uninitialized");
}();
static_assert(d_uninit_with_live_v3.phase == LifecyclePhase::held_stale_generation &&
              d_uninit_with_live_v3.is_hold && !d_uninit_with_live_v3.allow_create);

// 3. Active: join, stop, retire, and rearm (if credential-bound) admitted; no create/rejoin
constexpr auto d_active = classify(make_base_facts(), L"active");
static_assert(d_active.phase == LifecyclePhase::active && !d_active.is_hold);
static_assert(!d_active.allow_create && d_active.allow_join && d_active.allow_stop &&
              d_active.allow_rearm && d_active.allow_retire && !d_active.allow_rejoin);

constexpr auto d_active_no_cred = []() constexpr {
    auto f = make_base_facts();
    f.credential_bound = false;
    return classify(f, L"active");
}();
static_assert(d_active_no_cred.phase == LifecyclePhase::active && !d_active_no_cred.is_hold);
static_assert(d_active_no_cred.allow_join && d_active_no_cred.allow_stop &&
              !d_active_no_cred.allow_rearm && d_active_no_cred.allow_retire);

// 4. Stopped (rearm eligible): ONLY rearm and retire admitted; no join/stop/create/rejoin
constexpr auto d_stopped = classify(make_base_facts(), L"stopped_rearm_eligible");
static_assert(d_stopped.phase == LifecyclePhase::stopped_rearm_eligible && !d_stopped.is_hold);
static_assert(!d_stopped.allow_create && !d_stopped.allow_join && !d_stopped.allow_stop &&
              d_stopped.allow_rearm && d_stopped.allow_retire && !d_stopped.allow_rejoin);
static_assert(!implicit_restart_permitted(LifecyclePhase::stopped_rearm_eligible));

constexpr auto d_stopped_missing_cred = []() constexpr {
    auto f = make_base_facts();
    f.credential_bound = false;
    return classify(f, L"stopped_rearm_eligible");
}();
static_assert(d_stopped_missing_cred.phase == LifecyclePhase::held_uncertain &&
              d_stopped_missing_cred.is_hold && !d_stopped_missing_cred.allow_rearm &&
              !d_stopped_missing_cred.allow_retire);

// 5. Retired (rejoin eligible): ONLY rejoin admitted; live V3 must be absent
constexpr auto retired_facts = []() constexpr {
    auto f = make_base_facts();
    f.live_v3_qualified = false;
    f.generation_matches_live = false;
    return f;
}();
constexpr auto d_retired = classify(retired_facts, L"retired_rejoin_eligible");
static_assert(d_retired.phase == LifecyclePhase::retired_rejoin_eligible && !d_retired.is_hold);
static_assert(!d_retired.allow_create && !d_retired.allow_join && !d_retired.allow_stop &&
              !d_retired.allow_rearm && !d_retired.allow_retire && d_retired.allow_rejoin);

constexpr auto d_retired_still_live = []() constexpr {
    auto f = retired_facts;
    f.live_v3_qualified = true;
    return classify(f, L"retired_rejoin_eligible");
}();
static_assert(d_retired_still_live.phase == LifecyclePhase::held_stale_generation &&
              d_retired_still_live.is_hold && !d_retired_still_live.allow_rejoin);

// 6. All HOLD rules: wrong-root, stale-gen, uncertain, V2-no-auto-upgrade, missing companion
constexpr bool no_mutations(RouteDecision const& d) noexcept {
    return d.is_hold && !d.allow_create && !d.allow_join && !d.allow_stop &&
           !d.allow_rearm && !d.allow_retire && !d.allow_rejoin &&
           !d.auto_upgrade_v2_permitted && !d.implicit_restart_permitted;
}

static_assert(no_mutations(classify(make_base_facts(), L"held_uncertain")));
static_assert(no_mutations(classify(make_base_facts(), L"held_wrong_root")));
static_assert(no_mutations(classify(make_base_facts(), L"held_stale_generation")));
static_assert(no_mutations(classify(make_base_facts(), L"held_v2_no_auto_upgrade")));
static_assert(no_mutations(classify(make_base_facts(), L"bogus")));

// Defense-in-depth HOLD overrides even when JSON reports "active" or "uninitialized"
constexpr auto d_v2_override_uninit = []() constexpr {
    auto f = uninit_facts;
    f.live_v2_or_legacy_detected = true;
    return classify(f, L"uninitialized");
}();
static_assert(d_v2_override_uninit.phase == LifecyclePhase::held_v2_no_auto_upgrade &&
              no_mutations(d_v2_override_uninit));

constexpr auto d_v2_override_active = []() constexpr {
    auto f = make_base_facts();
    f.live_v2_or_legacy_detected = true;
    return classify(f, L"active");
}();
static_assert(d_v2_override_active.phase == LifecyclePhase::held_v2_no_auto_upgrade &&
              no_mutations(d_v2_override_active));
static_assert(!auto_upgrade_v2_permitted(LifecyclePhase::held_v2_no_auto_upgrade));

constexpr auto d_wrong_root_override = []() constexpr {
    auto f = make_base_facts();
    f.root_physical_matches_live = false;
    return classify(f, L"active");
}();
static_assert(d_wrong_root_override.phase == LifecyclePhase::held_wrong_root &&
              no_mutations(d_wrong_root_override));

constexpr auto d_stale_gen_override = []() constexpr {
    auto f = make_base_facts();
    f.generation_matches_live = false;
    return classify(f, L"active");
}();
static_assert(d_stale_gen_override.phase == LifecyclePhase::held_stale_generation &&
              no_mutations(d_stale_gen_override));

constexpr auto d_uncertain_override = []() constexpr {
    auto f = make_base_facts();
    f.has_uncertain_items = true;
    return classify(f, L"active");
}();
static_assert(d_uncertain_override.phase == LifecyclePhase::held_uncertain &&
              no_mutations(d_uncertain_override));

constexpr auto d_no_companion = []() constexpr {
    auto f = make_base_facts();
    f.exact_companion_pair = false;
    return classify(f, L"active");
}();
static_assert(d_no_companion.phase == LifecyclePhase::unavailable && no_mutations(d_no_companion));

// 7. Final Projection Vector Validation (Default-Plus Rule + ID1..ID7 Semantics)
constexpr LiveLayoutProof no_proof{};
constexpr LiveLayoutProof pack_proof_valid{true, 2, false, 0};
constexpr LiveLayoutProof pack_proof_singleton{true, 1, false, 0};
constexpr LiveLayoutProof split_proof_valid{false, 0, true, 2};
constexpr LiveLayoutProof split_proof_single_part{false, 0, true, 1};
constexpr LiveLayoutProof both_proofs_valid{true, 3, true, 4};

// Empty vector [] (default-plus (1,202) omitted, no other badges) is VALID on file & dir!
static_assert(validate_final_projection_vector(nullptr, 0, false, no_proof) == VectorRejection::ok);
static_assert(validate_final_projection_vector(nullptr, 0, true, no_proof) == VectorRejection::ok);
static_assert(validate_caller_base_vector(nullptr, 0, false) == VectorRejection::ok);

// Default-plus (1,202) OMITTED: [2(232)], [2(233)], [3,4,5,6], [3,4,6,7], [7]
constexpr std::array<PropertyEntry, 1> v_failed_only{{{2, 232}}};
constexpr std::array<PropertyEntry, 1> v_conflict_only{{{2, 233}}};
constexpr std::array<PropertyEntry, 4> v_pack_no_id1{{{3, 241}, {4, 242}, {5, 243}, {6, 244}}};
constexpr std::array<PropertyEntry, 4> v_split_no_id1{{{3, 241}, {4, 242}, {6, 244}, {7, 245}}};
constexpr std::array<PropertyEntry, 1> v_split_only{{{7, 245}}};
static_assert(validate_caller_base_vector(v_failed_only.data(), v_failed_only.size(), false) == VectorRejection::ok);
static_assert(validate_caller_base_vector(v_conflict_only.data(), v_conflict_only.size(), true) == VectorRejection::ok);
static_assert(validate_final_projection_vector(v_pack_no_id1.data(), v_pack_no_id1.size(), false, pack_proof_valid) == VectorRejection::ok);
static_assert(validate_final_projection_vector(v_split_no_id1.data(), v_split_no_id1.size(), false, split_proof_valid) == VectorRejection::ok);
static_assert(validate_final_projection_vector(v_split_only.data(), v_split_only.size(), false, split_proof_valid) == VectorRejection::ok);

// Default-plus (1,202) PRESENT: also accepted without forcing removal!
constexpr std::array<PropertyEntry, 1> v_included_only{{{1, 202}}};
constexpr std::array<PropertyEntry, 6> v_included_pack{{{1, 202}, {2, 232}, {3, 241}, {4, 242}, {5, 243}, {6, 244}}};
constexpr std::array<PropertyEntry, 6> v_included_split{{{1, 202}, {2, 233}, {3, 241}, {4, 242}, {6, 244}, {7, 245}}};
static_assert(validate_caller_base_vector(v_included_only.data(), v_included_only.size(), false) == VectorRejection::ok);
static_assert(validate_caller_base_vector(v_included_only.data(), v_included_only.size(), true) == VectorRejection::ok);
static_assert(validate_final_projection_vector(v_included_pack.data(), v_included_pack.size(), false, pack_proof_valid) == VectorRejection::ok);
static_assert(validate_final_projection_vector(v_included_split.data(), v_included_split.size(), false, split_proof_valid) == VectorRejection::ok);

// Excluded (1,231) preserved as sole entry; rejected when combined with any other badge
constexpr std::array<PropertyEntry, 1> v_excluded{{{1, 231}}};
constexpr std::array<PropertyEntry, 2> v_excluded_mixed{{{1, 231}, {3, 241}}};
static_assert(validate_caller_base_vector(v_excluded.data(), v_excluded.size(), false) == VectorRejection::ok);
static_assert(validate_caller_base_vector(v_excluded.data(), v_excluded.size(), true) == VectorRejection::ok);
static_assert(validate_caller_base_vector(v_excluded_mixed.data(), v_excluded_mixed.size(), false) == VectorRejection::excluded_not_sole);

// ID5/ID7 live proof requirement: caller-supplied ID5/ID7 without live proof (or < 2 members/parts) REJECTED!
static_assert(validate_caller_base_vector(v_pack_no_id1.data(), v_pack_no_id1.size(), false) == VectorRejection::id5_missing_live_proof);
static_assert(validate_final_projection_vector(v_pack_no_id1.data(), v_pack_no_id1.size(), false, pack_proof_singleton) == VectorRejection::id5_missing_live_proof);
static_assert(validate_caller_base_vector(v_split_only.data(), v_split_only.size(), false) == VectorRejection::id7_missing_live_proof);
static_assert(validate_final_projection_vector(v_split_only.data(), v_split_only.size(), false, split_proof_single_part) == VectorRejection::id7_missing_live_proof);

// ID5 & ID7 mutual exclusion even if caller somehow holds both proofs!
constexpr std::array<PropertyEntry, 2> v_pack_and_split{{{5, 243}, {7, 245}}};
static_assert(validate_final_projection_vector(v_pack_and_split.data(), v_pack_and_split.size(), false, both_proofs_valid) == VectorRejection::pack_and_split_mutually_exclusive);

// ID5 & ID7 disallowed on directories even with valid proofs!
static_assert(validate_final_projection_vector(v_pack_no_id1.data(), v_pack_no_id1.size(), true, pack_proof_valid) == VectorRejection::directory_pack_or_split);
static_assert(validate_final_projection_vector(v_split_only.data(), v_split_only.size(), true, split_proof_valid) == VectorRejection::directory_pack_or_split);

// Unsorted, duplicate, unknown tuple, and > 7 length rejections
constexpr std::array<PropertyEntry, 2> v_unsorted{{{4, 242}, {3, 241}}};
constexpr std::array<PropertyEntry, 2> v_duplicate{{{3, 241}, {3, 241}}};
constexpr std::array<PropertyEntry, 1> v_bad_icon{{{3, 999}}};
constexpr std::array<PropertyEntry, 1> v_bad_id{{{8, 245}}};
static_assert(validate_caller_base_vector(v_unsorted.data(), v_unsorted.size(), false) == VectorRejection::unsorted_or_duplicate);
static_assert(validate_caller_base_vector(v_duplicate.data(), v_duplicate.size(), false) == VectorRejection::unsorted_or_duplicate);
static_assert(validate_caller_base_vector(v_bad_icon.data(), v_bad_icon.size(), false) == VectorRejection::invalid_tuple);
static_assert(validate_caller_base_vector(v_bad_id.data(), v_bad_id.size(), false) == VectorRejection::invalid_tuple);
static_assert(validate_final_projection_vector(nullptr, 1, false, no_proof) == VectorRejection::invalid_length_or_null);
static_assert(validate_final_projection_vector(v_included_only.data(), 8, false, no_proof) == VectorRejection::invalid_length_or_null);

// Proof kind & managed master gating
static_assert(valid_proof_kind(L"policy-unpacked") && !proof_kind_requires_managed_master(L"policy-unpacked"));
static_assert(valid_proof_kind(L"marker2-manual") && proof_kind_requires_managed_master(L"marker2-manual"));
static_assert(valid_proof_kind(L"marker2-folder") && proof_kind_requires_managed_master(L"marker2-folder"));
static_assert(valid_proof_kind(L"marker2-replaced") && proof_kind_requires_managed_master(L"marker2-replaced"));
static_assert(valid_proof_kind(L"marker4-streaming") && proof_kind_requires_managed_master(L"marker4-streaming"));
static_assert(!valid_proof_kind(L"unknown-proof"));

} // namespace

int main() {
    // Runtime mirrors so CTest / direct invocation also exercises every branch.
    assert(parse_lifecycle_phase(L"active") == LifecyclePhase::active);
    assert(classify(make_base_facts(), L"active").allow_join);
    assert(!classify(make_base_facts(), L"stopped_rearm_eligible").allow_join);
    assert(classify(retired_facts, L"retired_rejoin_eligible").allow_rejoin);
    assert(validate_final_projection_vector(nullptr, 0, false, no_proof) == VectorRejection::ok);
    assert(validate_final_projection_vector(v_pack_no_id1.data(), v_pack_no_id1.size(), false, pack_proof_valid) == VectorRejection::ok);
    assert(validate_final_projection_vector(v_split_no_id1.data(), v_split_no_id1.size(), false, split_proof_valid) == VectorRejection::ok);
    assert(validate_final_projection_vector(v_pack_and_split.data(), v_pack_and_split.size(), false, both_proofs_valid) == VectorRejection::pack_and_split_mutually_exclusive);
    assert(phase_summary(LifecyclePhase::held_v2_no_auto_upgrade, false)[0] != L'\0');
    assert(phase_summary(LifecyclePhase::held_v2_no_auto_upgrade, true)[0] != L'\0');
    return 0;
}
