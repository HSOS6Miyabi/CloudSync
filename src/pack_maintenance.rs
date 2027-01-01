//! Compaction policy shared by the immutable pack stores: statistics in, plan
//! out. It reads no store and no clock, and it never authorizes a deletion.
use std::{cmp::Reverse, collections::BTreeMap};

/// Current use of one immutable pack. Only packs of the same group may merge.
#[derive(Clone, Debug)]
pub(crate) struct PackUse<G> {
    pub group: G,
    pub payload: u64,
    pub live: u64,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub target: u64,
    /// Live bytes one plan may copy.
    pub max_bytes: u64,
    pub max_groups: usize,
}

/// Reclaiming starts at `START_DEAD` percent and stops below `STOP_DEAD`, so
/// small changes around one threshold cannot trigger repeated rewrites.
const START_DEAD: u64 = 30;
const STOP_DEAD: u64 = 15;
/// A rewritten pack is at least half dead: each copied byte frees one or more.
const PACK_DEAD: u64 = 50;
/// Merging needs this many packs of similar size (within a factor of four), so
/// every merge moves a record at least one size tier up.
const MERGE_COUNT: usize = 8;

fn dead_percent(payload: u64, live: u64) -> u64 {
    ((payload - live) as u128 * 100 / payload.max(1) as u128) as u64
}

struct Plan<G> {
    groups: BTreeMap<G, Vec<String>>,
    bytes: u64,
    limits: Limits,
}

impl<G: Ord + Clone> Plan<G> {
    fn take(&mut self, group: &G, ids: &[(&String, u64)]) -> bool {
        let new: Vec<_> = ids
            .iter()
            .filter(|(id, _)| !self.groups.get(group).is_some_and(|v| v.contains(id)))
            .collect();
        let bytes = new.iter().map(|(_, live)| live).sum::<u64>();
        if self.bytes + bytes > self.limits.max_bytes
            || !self.groups.contains_key(group) && self.groups.len() >= self.limits.max_groups
        {
            return false;
        }
        self.bytes += bytes;
        self.groups
            .entry(group.clone())
            .or_default()
            .extend(new.into_iter().map(|(id, _)| (*id).clone()));
        true
    }
}

/// Packs to rewrite, by group, in a store that can later delete what it frees.
pub(crate) fn plan_reclaim<G: Ord + Clone>(
    packs: &BTreeMap<String, PackUse<G>>,
    limits: Limits,
) -> BTreeMap<G, Vec<String>> {
    let mut plan = Plan { groups: BTreeMap::new(), bytes: 0, limits };
    let used: Vec<_> = packs.iter().filter(|(_, p)| p.live > 0).collect();
    let payload = used.iter().map(|(_, p)| p.payload).sum::<u64>();
    let mut dead = payload - used.iter().map(|(_, p)| p.live).sum::<u64>();
    if dead >= 2 * limits.target && dead_percent(payload, payload - dead) >= START_DEAD {
        let mut worst: Vec<_> = used
            .iter()
            .filter(|(_, p)| dead_percent(p.payload, p.live) >= PACK_DEAD)
            .collect();
        worst.sort_by_key(|(id, p)| (Reverse(dead_percent(p.payload, p.live)), *id));
        for (id, p) in worst {
            if dead_percent(payload, payload - dead) < STOP_DEAD {
                break;
            }
            if plan.take(&p.group, &[(id, p.live)]) {
                dead -= p.payload - p.live;
            }
        }
    }
    let mut tiers: BTreeMap<(&G, u32), Vec<(&String, u64)>> = BTreeMap::new();
    for (id, p) in &used {
        if p.live * 4 < limits.target {
            tiers.entry((&p.group, p.live.ilog2() / 2)).or_default().push((id, p.live));
        }
    }
    for ((group, _), ids) in tiers {
        if ids.len() >= MERGE_COUNT {
            plan.take(group, &ids);
        }
    }
    plan.groups
}

/// Packs to merge, by group, so that about `surplus` fewer packs stay listed,
/// and how many fewer that is at least. For stores that keep every pack: it
/// costs space and only buys capacity.
pub(crate) fn plan_relief<G: Ord + Clone>(
    packs: &BTreeMap<String, PackUse<G>>,
    surplus: usize,
    limits: Limits,
) -> (BTreeMap<G, Vec<String>>, usize) {
    let mut plan = Plan { groups: BTreeMap::new(), bytes: 0, limits };
    let mut groups: BTreeMap<&G, Vec<(&String, u64)>> = BTreeMap::new();
    for (id, p) in packs {
        if p.live > 0 && p.live * 4 < limits.target {
            groups.entry(&p.group).or_default().push((id, p.live));
        }
    }
    let mut gains: Vec<_> = groups
        .into_iter()
        .filter_map(|(group, mut ids)| {
            // A group above the copy limit gives its smallest packs first.
            ids.sort_by_key(|(id, live)| (*live, *id));
            let mut bytes = 0;
            ids.retain(|(_, live)| {
                bytes += live;
                bytes <= limits.max_bytes
            });
            let bytes = ids.iter().map(|(_, live)| live).sum::<u64>();
            // Sequential filling leaves every two neighbours above one target.
            let output = (2 * bytes / limits.target) as usize + 1;
            (output < ids.len()).then(|| (ids.len() - output, bytes, group, ids))
        })
        .collect();
    gains.sort_by_key(|(gain, bytes, group, _)| (Reverse(*gain), *bytes, *group));
    let mut freed = 0;
    for (gain, _, group, ids) in gains {
        if freed >= surplus {
            break;
        }
        if plan.take(group, &ids) {
            freed += gain;
        }
    }
    (plan.groups, freed)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TARGET: u64 = 768 * 1024;
    const LIMITS: Limits = Limits { target: TARGET, max_bytes: 8 << 20, max_groups: 64 };

    struct Rng(u64);
    impl Rng {
        fn below(&mut self, n: u64) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (z ^ (z >> 31)) % n
        }
    }

    #[derive(Default)]
    struct Model {
        packs: BTreeMap<String, PackUse<u64>>,
        records: BTreeMap<u64, (u64, u64, String)>, // id -> group, bytes, pack
        next: u64,
        written: u64,
        moved: u64,
    }
    impl Model {
        fn put(&mut self, group: u64, items: &[(u64, u64)]) {
            let mut current: Option<String> = None;
            for &(id, len) in items {
                self.remove(id);
                let id_pack = match current.take() {
                    Some(p) if self.packs[&p].payload + len <= TARGET => p,
                    _ => {
                        self.next += 1;
                        let p = format!("{:08}", self.next);
                        self.packs.insert(p.clone(), PackUse { group, payload: 0, live: 0 });
                        p
                    }
                };
                let p = self.packs.get_mut(&id_pack).unwrap();
                p.payload += len;
                p.live += len;
                self.records.insert(id, (group, len, id_pack.clone()));
                current = Some(id_pack);
            }
        }
        fn remove(&mut self, id: u64) {
            if let Some((_, len, pack)) = self.records.remove(&id) {
                self.packs.get_mut(&pack).unwrap().live -= len;
            }
        }
        fn apply(&mut self, plan: &BTreeMap<u64, Vec<String>>) -> u64 {
            let before = self.moved;
            for (group, ids) in plan {
                let items: Vec<_> = self
                    .records
                    .iter()
                    .filter(|(_, r)| ids.contains(&r.2))
                    .map(|(id, r)| (*id, r.1))
                    .collect();
                assert!(ids.iter().all(|i| self.packs[i].group == *group && self.packs[i].live > 0));
                self.moved += items.iter().map(|i| i.1).sum::<u64>();
                self.put(*group, &items);
            }
            self.packs.retain(|_, p| p.live > 0);
            self.moved - before
        }
        fn settle(&mut self) {
            for round in 0.. {
                let plan = plan_reclaim(&self.packs, LIMITS);
                if plan.is_empty() {
                    return;
                }
                assert!(round < 64, "compaction does not converge: {plan:?}");
                assert!(self.apply(&plan) <= LIMITS.max_bytes);
            }
        }
        fn dead(&self) -> (u64, u64) {
            let payload = self.packs.values().map(|p| p.payload).sum::<u64>();
            (payload - self.packs.values().map(|p| p.live).sum::<u64>(), payload)
        }
    }

    #[test]
    fn random_histories_stay_bounded_and_converge() {
        for seed in 0..40 {
            let mut g = Rng(seed);
            let mut m = Model::default();
            let groups = 1 + g.below(20);
            for step in 0..300 {
                let group = g.below(groups);
                let items: Vec<_> = (0..1 + g.below(12))
                    .map(|_| (group * 1000 + g.below(60), 1 + (1 << (8 + g.below(9))) + g.below(200)))
                    .collect::<BTreeMap<_, _>>()
                    .into_iter()
                    .collect();
                m.written += items.iter().map(|i| i.1).sum::<u64>();
                m.put(group, &items);
                for _ in 0..g.below(4) {
                    m.remove(group * 1000 + g.below(60));
                }
                m.packs.retain(|_, p| p.live > 0);
                let content: u64 = m.records.values().map(|r| r.1).sum();
                m.settle();
                assert_eq!(content, m.records.values().map(|r| r.1).sum::<u64>());
                let (dead, payload) = m.dead();
                // Above the start line only when no single pack is half dead.
                assert!(
                    dead < 2 * TARGET
                        || dead_percent(payload, payload - dead) < START_DEAD
                        || m.packs.values().all(|p| dead_percent(p.payload, p.live) < PACK_DEAD),
                    "seed {seed} step {step}: {dead} of {payload}"
                );
            }
            // Reclaiming copies at most what it frees; merging is one copy per
            // size tier between 256 bytes and a quarter of the target.
            assert!(m.moved <= 8 * m.written, "seed {seed}: {} for {}", m.moved, m.written);
            // At most seven packs in each of the ten tiers, plus full ones.
            for group in 0..groups {
                let small = m.packs.values().filter(|p| p.group == group && p.live * 4 < TARGET).count();
                assert!(small <= 7 * 10, "seed {seed}: {small} small packs");
            }
        }
    }

    #[test]
    fn rewriting_waits_for_the_start_line_and_stops_at_the_stop_line() {
        // 100 packs of one target each; `n` of them keep 40% live bytes.
        let store = |n: usize| -> BTreeMap<String, PackUse<u64>> {
            (0..100)
                .map(|i| {
                    let live = if i < n { TARGET * 2 / 5 } else { TARGET };
                    (format!("{i:03}"), PackUse { group: i as u64, payload: TARGET, live })
                })
                .collect()
        };
        let wide = Limits { max_bytes: u64::MAX, max_groups: 1000, ..LIMITS };
        assert!(plan_reclaim(&store(49), wide).is_empty(), "29% dead is below the start line");
        let plan = plan_reclaim(&store(51), wide);
        assert!((25..=28).contains(&plan.len()), "stops near 15% dead, not at zero: {}", plan.len());
        let few = plan_reclaim(&store(51), Limits { max_groups: 3, ..wide });
        assert_eq!(few.len(), 3);
    }

    #[test]
    fn small_stores_are_left_alone() {
        let packs: BTreeMap<_, _> = (0..7)
            .map(|i| (i.to_string(), PackUse { group: 0, payload: 1000, live: 10 }))
            .collect();
        assert!(plan_reclaim(&packs, LIMITS).is_empty(), "99% dead, but only 7 KB");
    }

    #[test]
    fn relief_frees_the_surplus_and_then_stops() {
        for seed in 0..40 {
            let mut g = Rng(seed);
            let mut m = Model::default();
            let groups = 20 + g.below(80);
            for i in 0..450 {
                m.put(g.below(groups), &[(i, 1 + g.below(4000))]);
            }
            let mut rounds = 0;
            while m.packs.len() > 350 {
                let before = m.packs.len();
                let (plan, freed) = plan_relief(&m.packs, before - 350, LIMITS);
                assert!(!plan.is_empty() && plan.len() <= LIMITS.max_groups, "seed {seed}");
                m.apply(&plan);
                assert!(freed > 0 && m.packs.len() <= before - freed);
                rounds += 1;
            }
            assert!(rounds <= 2, "seed {seed}: {rounds} rounds");
            assert_eq!(m.records.len(), 450);
            assert!(plan_relief(&m.packs, 0, LIMITS).0.is_empty());
        }
    }

    #[test]
    fn relief_skips_groups_that_cannot_shrink() {
        let packs: BTreeMap<_, _> = (0..500u64)
            .map(|i| (i.to_string(), PackUse { group: i, payload: 2000, live: 2000 }))
            .collect();
        assert!(plan_relief(&packs, 100, LIMITS).0.is_empty());
    }

    #[test]
    fn relief_copies_part_of_a_group_above_the_limit() {
        let packs: BTreeMap<_, _> = (0..100u64)
            .map(|i| (format!("{i:03}"), PackUse { group: 0, payload: TARGET / 5, live: TARGET / 5 }))
            .collect();
        let (plan, freed) = plan_relief(&packs, 90, LIMITS);
        let copied = plan[&0].len() as u64 * (TARGET / 5);
        assert!(copied <= LIMITS.max_bytes && copied > LIMITS.max_bytes - TARGET && freed > 25, "{copied} {freed}");
    }
}
