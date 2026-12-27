//! Prospective V2-only capacity arithmetic model. No shipping caller, schema,
//! provider limit, active quota/reservation, or existing-file authorization.
//! All tests exercise extents, never large allocations or actual I/O.
const MIB: u64 = 1024 * 1024;
const GIB: u64 = 1024 * MIB;
const LOGICAL_MAX: u64 = 16 * GIB;
const DATA_WIRE_MAX: u64 = 17 * GIB;
const MEMBER_MAX: u64 = 256 * MIB;
const SIDECAR_MAX: u64 = 256 * 1024 + 1024;
const MARKER_MAX: u64 = 128 * 1024;
const MEMBERS_MAX: usize = 128;
const MANIFEST_MAX: usize = 48 * 1024;
const SEALED_MANIFEST_MAX: usize = MANIFEST_MAX + 1024;
const STAGE_BUDGET_MAX: u64 = 128 * GIB;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Extent {
    offset: u64,
    bytes: u64,
}
#[derive(Clone, Copy)]
struct Group<'a> {
    // Independent authenticated whole wire length; not a sum-derived identity.
    wire: u64,
    parts: &'a [Extent],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Admission {
    logical_bytes: u64,
    physical_bytes: u64,
    members: usize,
    sealed_manifest_bytes: usize,
    // Read path conservative upper bound: verified wire + V1 fetch copy +
    // unseal stage, then decoder output + final exclusive logical copy.
    // No write-side or remote reservation guarantee.
    new_private_stage_bytes: u64,
}
fn group(g: Group<'_>, cap: u64, empty_allowed: bool) -> Option<()> {
    if g.wire > cap || g.parts.is_empty() || g.parts.len() > MEMBERS_MAX {
        return None;
    }
    if g.wire == 0 {
        return (empty_allowed
            && g.parts
                == [Extent {
                    offset: 0,
                    bytes: 0,
                }])
        .then_some(());
    }
    let mut offset = 0u64;
    for part in g.parts {
        if part.offset != offset || part.bytes == 0 || part.bytes > MEMBER_MAX {
            return None;
        }
        offset = offset.checked_add(part.bytes)?;
        if offset > g.wire {
            return None;
        }
    }
    (offset == g.wire).then_some(())
}
fn admit(
    logical: u64,
    data: Group<'_>,
    sidecar: Option<Group<'_>>,
    marker_sizes: &[u64],
    manifest_bytes: (usize, usize),
) -> Option<Admission> {
    let (plaintext, sealed) = manifest_bytes;
    if logical > LOGICAL_MAX
        || marker_sizes.len() > MEMBERS_MAX
        || plaintext == 0
        || plaintext > MANIFEST_MAX
        || sealed <= plaintext
        || sealed > SEALED_MANIFEST_MAX
    {
        return None;
    }
    group(data, DATA_WIRE_MAX, true)?;
    let (side_bytes, side_count) = match sidecar {
        Some(side) => {
            group(side, SIDECAR_MAX, false)?;
            (side.wire, side.parts.len())
        }
        None => (0, 0),
    };
    let members = data
        .parts
        .len()
        .checked_add(side_count)?
        .checked_add(marker_sizes.len())?;
    if members > MEMBERS_MAX {
        return None;
    }
    let marker_bytes = marker_sizes.iter().try_fold(0u64, |sum, &size| {
        if size == 0 || size > MARKER_MAX {
            return None;
        }
        sum.checked_add(size).filter(|&n| n <= MARKER_MAX)
    })?;
    let wire = data.wire.checked_add(side_bytes)?;
    let physical_bytes = wire.checked_add(marker_bytes)?;
    let new_private_stage_bytes = wire
        .checked_mul(3)?
        .checked_add(logical.checked_mul(2)?)?
        .checked_add(marker_bytes)?
        .checked_add(u64::try_from(plaintext).ok()?)?
        .checked_add(u64::try_from(sealed).ok()?)?;
    Some(Admission {
        logical_bytes: logical,
        physical_bytes,
        members,
        sealed_manifest_bytes: sealed,
        new_private_stage_bytes,
    })
}
impl Admission {
    // Retained/active accounting and actual usable free-space snapshot must be
    // independently supplied by a future private stage allocator. A pure
    // arithmetic PASS is not a reservation or evidence of free space.
    fn fits_read_stage_budget(
        self,
        configured_budget: u64,
        charged_retained_or_active: u64,
        usable_free_snapshot: Option<u64>,
    ) -> bool {
        configured_budget > 0
            && configured_budget <= STAGE_BUDGET_MAX
            && charged_retained_or_active
                .checked_add(self.new_private_stage_bytes)
                .is_some_and(|used| used <= configured_budget)
            && usable_free_snapshot.is_some_and(|free| self.new_private_stage_bytes <= free)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn model(
        logical: u64,
        data: Group<'_>,
        sidecar: Option<Group<'_>>,
        marker_sizes: &[u64],
    ) -> Option<Admission> {
        admit(logical, data, sidecar, marker_sizes, (100, 120))
    }
    fn parts(total: u64, unit: u64) -> Vec<Extent> {
        assert!(unit > 0 && total.div_ceil(unit) <= MEMBERS_MAX as u64);
        if total == 0 {
            return vec![Extent {
                offset: 0,
                bytes: 0,
            }];
        }
        (0..total.div_ceil(unit))
            .map(|n| {
                let offset = n * unit;
                Extent {
                    offset,
                    bytes: unit.min(total - offset),
                }
            })
            .collect()
    }
    #[test]
    fn future_v2_capacity_admits_large_extents_without_large_allocation() {
        let p = parts(DATA_WIRE_MAX, MEMBER_MAX);
        let d = Group {
            wire: DATA_WIRE_MAX,
            parts: &p,
        };
        let sp = parts(SIDECAR_MAX, MEMBER_MAX);
        let s = Group {
            wire: SIDECAR_MAX,
            parts: &sp,
        };
        let a = model(LOGICAL_MAX, d, Some(s), &[32, 16]).unwrap();
        assert_eq!(a.members, 71);
        assert_eq!(a.sealed_manifest_bytes, 120); // 68 data + 1 sidecar + 2 marker.
        assert_eq!(a.physical_bytes, DATA_WIRE_MAX + SIDECAR_MAX + 48);
        assert_eq!(
            a.new_private_stage_bytes,
            83 * GIB + 3 * SIDECAR_MAX + 48 + 220
        );
        assert!(a.fits_read_stage_budget(96 * GIB, GIB, Some(84 * GIB)));
        assert!(!a.fits_read_stage_budget(64 * GIB, 0, Some(128 * GIB)));
        assert!(!a.fits_read_stage_budget(96 * GIB, 14 * GIB, Some(128 * GIB)));
        assert!(!a.fits_read_stage_budget(96 * GIB, 0, None));
        assert!(!a.fits_read_stage_budget(96 * GIB, 0, Some(80 * GIB)));
        assert!(!a.fits_read_stage_budget(96 * GIB, u64::MAX, Some(u64::MAX)));
        assert!(!a.fits_read_stage_budget(u64::MAX, 0, Some(u64::MAX)));
        assert!(model(LOGICAL_MAX + 1, d, Some(s), &[32]).is_none());
        assert!(model(
            LOGICAL_MAX,
            Group {
                wire: DATA_WIRE_MAX + 1,
                parts: &p
            },
            None,
            &[]
        )
        .is_none());
    }
    #[test]
    fn future_v2_capacity_rejects_invalid_members_and_budget_boundaries() {
        let empty_part = [Extent {
            offset: 0,
            bytes: 0,
        }];
        let empty_group = Group {
            wire: 0,
            parts: &empty_part,
        };
        let admitted = admit(
            0,
            empty_group,
            None,
            &[],
            (MANIFEST_MAX, SEALED_MANIFEST_MAX),
        )
        .unwrap();
        assert_eq!(admitted.sealed_manifest_bytes, SEALED_MANIFEST_MAX);
        assert!(admit(
            0,
            empty_group,
            None,
            &[],
            (MANIFEST_MAX + 1, SEALED_MANIFEST_MAX)
        )
        .is_none());
        assert!(admit(
            0,
            empty_group,
            None,
            &[],
            (MANIFEST_MAX, SEALED_MANIFEST_MAX + 1)
        )
        .is_none());
        assert!(admit(0, empty_group, None, &[], (0, 1)).is_none());
        assert!(admit(0, empty_group, None, &[], (100, 100)).is_none());
        let p = parts(GIB + 1, MEMBER_MAX);
        let d = Group {
            wire: GIB + 1,
            parts: &p,
        };
        let a = model(GIB + 1, d, None, &[1]).unwrap();
        assert!(a.fits_read_stage_budget(
            a.new_private_stage_bytes,
            0,
            Some(a.new_private_stage_bytes)
        ));
        assert!(!a.fits_read_stage_budget(
            a.new_private_stage_bytes - 1,
            0,
            Some(a.new_private_stage_bytes)
        ));
        assert!(!a.fits_read_stage_budget(
            a.new_private_stage_bytes,
            0,
            Some(a.new_private_stage_bytes - 1)
        ));
        let mut changed = p.clone();
        changed[1].offset += 1;
        assert!(model(
            GIB + 1,
            Group {
                wire: GIB + 1,
                parts: &changed
            },
            None,
            &[]
        )
        .is_none());
        let large = [Extent {
            offset: 0,
            bytes: MEMBER_MAX + 1,
        }];
        assert!(model(
            MEMBER_MAX + 1,
            Group {
                wire: MEMBER_MAX + 1,
                parts: &large
            },
            None,
            &[]
        )
        .is_none());
        let p128 = parts(128 * MIB, MIB);
        assert!(model(
            128 * MIB,
            Group {
                wire: 128 * MIB,
                parts: &p128
            },
            None,
            &[1]
        )
        .is_none());
        assert!(model(GIB + 1, d, None, &[MARKER_MAX, 1]).is_none());
        assert!(model(GIB + 1, d, None, &[0]).is_none());
        let empty = [Extent {
            offset: 0,
            bytes: 0,
        }];
        let e = Group {
            wire: 0,
            parts: &empty,
        };
        assert_eq!(model(0, e, None, &[]).unwrap().new_private_stage_bytes, 220);
        assert!(model(0, e, Some(e), &[]).is_none());
        assert!(model(
            0,
            Group {
                wire: 0,
                parts: &[]
            },
            None,
            &[]
        )
        .is_none());
    }
}
