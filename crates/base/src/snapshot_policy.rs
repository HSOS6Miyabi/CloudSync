//! Bound snapshot creation independently of filesystem event frequency.
//! A pending change remains pending until its commit succeeds.
//!
//! Also provides reusable bounded as-of browse snapshot caching for large
//! history/recycle directory paging. Browse snapshots are strictly read-only
//! presentation state: they never carry file contents, filesystem handles,
//! SQLite transactions, or mutation/delete/restore/overwrite authorization.
use anyhow::{ensure,Context,Result};
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;
use std::time::{Duration,Instant};

#[derive(Clone,Copy,Debug)]
pub struct Policy{
    pub quiet:Duration,
    pub max_delay:Duration,
    pub min_interval:Duration,
}
impl Default for Policy{
    fn default()->Self{Self{quiet:Duration::from_secs(30),max_delay:Duration::from_secs(120),min_interval:Duration::from_secs(30)}}
}
impl Policy{
    pub fn validate(&self)->Result<()>{
        ensure!(!self.min_interval.is_zero()&&self.quiet<=self.max_delay&&self.min_interval<=self.max_delay,
            "invalid snapshot intervals");
        Ok(())
    }
}
pub struct Pending{
    policy:Policy,
    first:Option<Instant>,
    latest:Option<Instant>,
    attempt:Option<Instant>,
}
impl Pending{
    pub fn new(policy:Policy)->Result<Self>{
        policy.validate()?;
        Ok(Self{policy,first:None,latest:None,attempt:None})
    }
    pub fn changed(&mut self,now:Instant){
        self.first.get_or_insert(now);self.latest=Some(now);
    }
    pub fn due(&self,now:Instant)->bool{
        let (Some(first),Some(latest))=(self.first,self.latest)else{return false};
        if self.attempt.is_some_and(|t|now.saturating_duration_since(t)<self.policy.min_interval){return false;}
        now.saturating_duration_since(latest)>=self.policy.quiet||
            now.saturating_duration_since(first)>=self.policy.max_delay
    }
    pub fn attempted(&mut self,now:Instant){self.attempt=Some(now);}
    pub fn completed(&mut self){self.first=None;self.latest=None;}
}

/// Isolation key for a read-only as-of browse snapshot.
/// Every component must be non-zero so unbound/unverified queries cannot alias.
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord,Hash)]
pub struct BrowseSnapshotKey{
    pub owner:[u8;32],
    pub workspace:[u8;32],
    pub scope:[u8;32],
    pub epoch:u64,
}
impl BrowseSnapshotKey{
    pub fn new(owner:[u8;32],workspace:[u8;32],scope:[u8;32],epoch:u64)->Result<Self>{
        let key=Self{owner,workspace,scope,epoch};
        key.validate()?;
        Ok(key)
    }
    pub fn validate(&self)->Result<()>{
        ensure!(
            self.owner!=[0;32]&&self.workspace!=[0;32]&&self.scope!=[0;32]&&self.epoch>0,
            "browse snapshot key requires non-zero owner, workspace, scope, and positive epoch"
        );
        Ok(())
    }
    pub fn same_scope_identity(&self,other:&Self)->bool{
        self.owner==other.owner&&self.workspace==other.workspace&&self.scope==other.scope
    }
}

/// Explicit reason why a browse snapshot could not be retained in memory or was
/// truncated to stay within bounded resource limits.
#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum BrowseDegradedReason{
    RowCapExceeded,
    MemoryCapExceeded,
    LowMemoryFallback,
}

/// Bounded degradation metadata returned alongside paged browse responses.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrowseDegradation{
    pub truncated:bool,
    pub degraded_reason:Option<BrowseDegradedReason>,
    pub retained_rows:usize,
    pub observed_rows:usize,
    pub estimated_bytes:usize,
}

/// Hard TTL, cardinality, row, and approximate memory bounds for browse snapshots.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct BrowseSnapshotLimits{
    pub ttl:Duration,
    pub max_entries:usize,
    pub max_rows_per_snapshot:usize,
    pub max_bytes_per_snapshot:usize,
    pub max_total_bytes:usize,
}
impl Default for BrowseSnapshotLimits{
    fn default()->Self{
        Self{
            ttl:Duration::from_secs(120),
            max_entries:8,
            max_rows_per_snapshot:20_000,
            max_bytes_per_snapshot:32*1024*1024,
            max_total_bytes:64*1024*1024,
        }
    }
}
impl BrowseSnapshotLimits{
    pub fn validate(&self)->Result<()>{
        ensure!(
            !self.ttl.is_zero()
                &&self.max_entries>0
                &&self.max_rows_per_snapshot>0
                &&self.max_bytes_per_snapshot>0
                &&self.max_total_bytes>=self.max_bytes_per_snapshot,
            "invalid browse snapshot limits"
        );
        Ok(())
    }
    /// Low-memory profile suitable for constrained devices or bounded degradation tests.
    pub fn low_memory()->Self{
        Self{
            ttl:Duration::from_secs(60),
            max_entries:2,
            max_rows_per_snapshot:1_000,
            max_bytes_per_snapshot:512*1024,
            max_total_bytes:1024*1024,
        }
    }
}

/// Public read-only metadata describing a cached or degraded browse snapshot.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct BrowseSnapshotMeta{
    pub key:BrowseSnapshotKey,
    pub cursor_digest:String,
    pub as_of_unix_ms:u64,
    pub ttl_ms:u64,
    pub row_count:usize,
    pub estimated_bytes:usize,
    pub truncated:bool,
    pub degraded_reason:Option<BrowseDegradedReason>,
}

/// Result of attempting to retain an observed browse snapshot in cache.
#[derive(Clone,Debug,PartialEq,Eq)]
pub enum BrowseInsertOutcome{
    /// Snapshot fit within row/byte limits and is retained in the cache.
    Cached(BrowseSnapshotMeta),
    /// Snapshot exceeded row or memory cap; not retained in cache (zero lingering RAM).
    BypassedOverBudget{
        reason:BrowseDegradedReason,
        meta:BrowseSnapshotMeta,
    },
}
impl BrowseInsertOutcome{
    pub fn meta(&self)->&BrowseSnapshotMeta{
        match self{
            Self::Cached(m)=>m,
            Self::BypassedOverBudget{meta,..}=>meta,
        }
    }
    pub fn is_cached(&self)->bool{matches!(self,Self::Cached(_))}
}

/// Observable counters for diagnostics, benchmarks, and unit tests.
#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub struct BrowseSnapshotStats{
    pub hits:u64,
    pub misses:u64,
    pub expired_evictions:u64,
    pub capacity_evictions:u64,
    pub epoch_replacements:u64,
    pub cursor_rejects:u64,
    pub bypassed_over_budget:u64,
    pub explicit_invalidations:u64,
}

/// Retained read-only snapshot entry inside [`BrowseSnapshotCache`].
#[derive(Debug)]
pub struct BrowseSnapshotEntry<T>{
    meta:BrowseSnapshotMeta,
    created_at:Instant,
    expires_at:Instant,
    last_accessed:Instant,
    access_order:u64,
    payload:T,
}
impl<T> BrowseSnapshotEntry<T>{
    pub fn payload(&self)->&T{&self.payload}
    pub fn key(&self)->&BrowseSnapshotKey{&self.meta.key}
    pub fn cursor_digest(&self)->&str{&self.meta.cursor_digest}
    pub fn as_of_unix_ms(&self)->u64{self.meta.as_of_unix_ms}
    pub fn ttl_ms(&self)->u64{self.meta.ttl_ms}
    pub fn row_count(&self)->usize{self.meta.row_count}
    pub fn estimated_bytes(&self)->usize{self.meta.estimated_bytes}
    pub fn truncated(&self)->bool{self.meta.truncated}
    pub fn degraded_reason(&self)->Option<BrowseDegradedReason>{self.meta.degraded_reason}
    pub fn metadata(&self)->&BrowseSnapshotMeta{&self.meta}
    pub fn created_at(&self)->Instant{self.created_at}
    pub fn last_accessed(&self)->Instant{self.last_accessed}
    pub fn remaining_ms(&self,now:Instant)->Option<u64>{
        (now<self.expires_at).then(||self.expires_at.duration_since(now).as_millis() as u64)
    }
}

fn valid_hex_digest(digest:&str)->bool{
    digest.len()==64
        &&digest.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f'))
        &&digest.bytes().any(|b|b!=b'0')
}

/// Bounded in-memory as-of browse snapshot cache keyed by `(owner, workspace, scope, epoch)`.
///
/// Invariants:
/// - Read-only presentation state only; write/delete/restore/overwrite paths must
///   NEVER read authorization from this cache.
/// - Stale epochs for the same `(owner, workspace, scope)` are evicted on insert.
/// - Expired snapshots are purged automatically before lookup or admission.
/// - Total retained bytes never exceed `limits.max_total_bytes` and entry count
///   never exceeds `limits.max_entries`.
/// - Oversized snapshots exceeding `max_rows_per_snapshot` or `max_bytes_per_snapshot`
///   are never retained; they degrade explicitly with [`BrowseInsertOutcome::BypassedOverBudget`].
pub struct BrowseSnapshotCache<T>{
    limits:BrowseSnapshotLimits,
    entries:BTreeMap<BrowseSnapshotKey,BrowseSnapshotEntry<T>>,
    total_bytes:usize,
    next_access_order:u64,
    stats:BrowseSnapshotStats,
}
impl<T> BrowseSnapshotCache<T>{
    pub fn new(limits:BrowseSnapshotLimits)->Result<Self>{
        limits.validate()?;
        Ok(Self{
            limits,
            entries:BTreeMap::new(),
            total_bytes:0,
            next_access_order:0,
            stats:BrowseSnapshotStats::default(),
        })
    }
    pub fn with_defaults()->Self{
        Self::new(BrowseSnapshotLimits::default()).expect("default browse snapshot limits are valid")
    }
    pub fn limits(&self)->BrowseSnapshotLimits{self.limits}
    pub fn len(&self)->usize{self.entries.len()}
    pub fn is_empty(&self)->bool{self.entries.is_empty()}
    pub fn total_bytes(&self)->usize{self.total_bytes}
    pub fn stats(&self)->BrowseSnapshotStats{self.stats}

    fn next_order(&mut self)->u64{
        self.next_access_order=self.next_access_order.saturating_add(1);
        self.next_access_order
    }

    fn remove_entry(&mut self,key:&BrowseSnapshotKey)->Option<BrowseSnapshotEntry<T>>{
        let removed=self.entries.remove(key)?;
        self.total_bytes=self.total_bytes.saturating_sub(removed.meta.estimated_bytes);
        Some(removed)
    }

    /// Purge all entries whose TTL has elapsed at `now`.
    pub fn purge_expired(&mut self,now:Instant)->usize{
        let expired:Vec<BrowseSnapshotKey>=self
            .entries
            .iter()
            .filter_map(|(k,e)|(now>=e.expires_at).then_some(*k))
            .collect();
        let count=expired.len();
        for key in expired{
            let _=self.remove_entry(&key);
        }
        self.stats.expired_evictions=self.stats.expired_evictions.saturating_add(count as u64);
        count
    }

    fn evict_lru_one(&mut self)->bool{
        let Some(oldest_key)=self
            .entries
            .iter()
            .min_by_key(|(_,e)|e.access_order)
            .map(|(k,_)|*k)
        else{
            return false;
        };
        let _=self.remove_entry(&oldest_key);
        self.stats.capacity_evictions=self.stats.capacity_evictions.saturating_add(1);
        true
    }

    /// Reject a delayed lower epoch while a later scope snapshot is retained.
    /// Call before refresh invalidation as well as insertion; this is not a
    /// replacement for the owner's current job-generation fence at completion.
    pub fn require_not_older_epoch(&mut self,key:&BrowseSnapshotKey,now:Instant)->Result<()>{
        key.validate()?;
        self.purge_expired(now);
        ensure!(!self.entries.keys().any(|k|k.same_scope_identity(key)&&k.epoch>key.epoch),
            "browse snapshot epoch superseded; refresh required");
        Ok(())
    }

    /// Admit a bounded as-of snapshot bound to `key` and `cursor_digest`.
    /// Any previous epoch for the same `(owner, workspace, scope)` is evicted so
    /// stale epochs never linger in memory.
    #[allow(clippy::too_many_arguments)]
    pub fn insert(
        &mut self,
        key:BrowseSnapshotKey,
        cursor_digest:String,
        as_of_unix_ms:u64,
        row_count:usize,
        estimated_bytes:usize,
        truncated:bool,
        degraded_reason:Option<BrowseDegradedReason>,
        payload:T,
        now:Instant,
    )->Result<BrowseInsertOutcome>{
        key.validate()?;
        ensure!(valid_hex_digest(&cursor_digest),"browse snapshot cursor_digest invalid");
        ensure!(as_of_unix_ms<=i64::MAX as u64,"browse snapshot timestamp out of range");
        ensure!(truncated||degraded_reason.is_none(),"non-truncated browse snapshot cannot carry degraded_reason");

        self.require_not_older_epoch(&key,now)?;

        // Only replace equal or older epochs. A delayed lower-epoch result
        // must never invalidate the retained newer snapshot.
        let same_scope_keys:Vec<BrowseSnapshotKey>=self
            .entries
            .keys()
            .copied()
            .filter(|k|k.same_scope_identity(&key))
            .collect();
        for old_key in same_scope_keys{
            let _=self.remove_entry(&old_key);
            self.stats.epoch_replacements=self.stats.epoch_replacements.saturating_add(1);
        }

        let ttl_ms=u64::try_from(self.limits.ttl.as_millis()).unwrap_or(u64::MAX);
        let mut meta=BrowseSnapshotMeta{
            key,
            cursor_digest,
            as_of_unix_ms,
            ttl_ms,
            row_count,
            estimated_bytes,
            truncated,
            degraded_reason,
        };

        if row_count>self.limits.max_rows_per_snapshot{
            meta.truncated=true;
            meta.degraded_reason=Some(BrowseDegradedReason::RowCapExceeded);
            self.stats.bypassed_over_budget=self.stats.bypassed_over_budget.saturating_add(1);
            return Ok(BrowseInsertOutcome::BypassedOverBudget{
                reason:BrowseDegradedReason::RowCapExceeded,
                meta,
            });
        }
        if estimated_bytes>self.limits.max_bytes_per_snapshot{
            meta.truncated=true;
            meta.degraded_reason=Some(BrowseDegradedReason::MemoryCapExceeded);
            self.stats.bypassed_over_budget=self.stats.bypassed_over_budget.saturating_add(1);
            return Ok(BrowseInsertOutcome::BypassedOverBudget{
                reason:BrowseDegradedReason::MemoryCapExceeded,
                meta,
            });
        }

        let expires_at=now
            .checked_add(self.limits.ttl)
            .context("browse snapshot deadline overflow")?;

        while self.entries.len()>=self.limits.max_entries
            ||self.total_bytes.saturating_add(estimated_bytes)>self.limits.max_total_bytes
        {
            if !self.evict_lru_one(){
                break;
            }
        }

        let order=self.next_order();
        let out_meta=meta.clone();
        self.total_bytes=self.total_bytes.saturating_add(estimated_bytes);
        self.entries.insert(
            key,
            BrowseSnapshotEntry{
                meta,
                created_at:now,
                expires_at,
                last_accessed:now,
                access_order:order,
                payload,
            },
        );
        Ok(BrowseInsertOutcome::Cached(out_meta))
    }

    /// Look up an active, non-expired snapshot matching exact `key` and (when
    /// supplied) exact `expected_cursor_digest`.
    pub fn get(
        &mut self,
        key:&BrowseSnapshotKey,
        expected_cursor_digest:Option<&str>,
        now:Instant,
    )->Option<&BrowseSnapshotEntry<T>>{
        if key.validate().is_err(){
            self.stats.misses=self.stats.misses.saturating_add(1);
            return None;
        }
        self.purge_expired(now);

        let digest_ok=match self.entries.get(key){
            None=>{
                self.stats.misses=self.stats.misses.saturating_add(1);
                return None;
            }
            Some(entry)=>expected_cursor_digest.is_none_or(|d|entry.meta.cursor_digest==d),
        };
        if !digest_ok{
            self.stats.misses=self.stats.misses.saturating_add(1);
            self.stats.cursor_rejects=self.stats.cursor_rejects.saturating_add(1);
            return None;
        }

        let order=self.next_order();
        let entry=self.entries.get_mut(key)?;
        entry.last_accessed=now;
        entry.access_order=order;
        self.stats.hits=self.stats.hits.saturating_add(1);
        self.entries.get(key)
    }

    /// Explicitly invalidate one exact `(owner, workspace, scope, epoch)` entry.
    pub fn invalidate_key(&mut self,key:&BrowseSnapshotKey)->bool{
        if self.remove_entry(key).is_some(){
            self.stats.explicit_invalidations=self.stats.explicit_invalidations.saturating_add(1);
            true
        }else{
            false
        }
    }

    /// Explicitly invalidate all epochs for `(owner, workspace, scope)` (e.g. Refresh or mutation).
    pub fn invalidate_scope(&mut self,owner:[u8;32],workspace:[u8;32],scope:[u8;32])->usize{
        let keys:Vec<BrowseSnapshotKey>=self
            .entries
            .keys()
            .copied()
            .filter(|k|k.owner==owner&&k.workspace==workspace&&k.scope==scope)
            .collect();
        let count=keys.len();
        for key in keys{
            let _=self.remove_entry(&key);
        }
        self.stats.explicit_invalidations=self.stats.explicit_invalidations.saturating_add(count as u64);
        count
    }

    /// Explicitly invalidate all scopes for `(owner, workspace)` (e.g. workspace switch/disconnect).
    pub fn invalidate_workspace(&mut self,owner:[u8;32],workspace:[u8;32])->usize{
        let keys:Vec<BrowseSnapshotKey>=self
            .entries
            .keys()
            .copied()
            .filter(|k|k.owner==owner&&k.workspace==workspace)
            .collect();
        let count=keys.len();
        for key in keys{
            let _=self.remove_entry(&key);
        }
        self.stats.explicit_invalidations=self.stats.explicit_invalidations.saturating_add(count as u64);
        count
    }

    pub fn clear(&mut self){
        let count=self.entries.len();
        self.entries.clear();
        self.total_bytes=0;
        self.stats.explicit_invalidations=self.stats.explicit_invalidations.saturating_add(count as u64);
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn digest(ch:char)->String{std::iter::repeat_n(ch,64).collect()}
    fn key(owner:u8,workspace:u8,scope:u8,epoch:u64)->BrowseSnapshotKey{
        BrowseSnapshotKey::new([owner;32],[workspace;32],[scope;32],epoch).unwrap()
    }
    #[test]
    fn idle_and_burst_changes(){
        let t=Instant::now();let at=|s|t+Duration::from_secs(s);
        let mut g=Pending::new(Policy::default()).unwrap();
        assert!(!g.due(at(600)));
        g.changed(at(0));g.changed(at(10));g.changed(at(20));
        assert!(!g.due(at(49)));assert!(g.due(at(50)));
        g.attempted(at(50));g.completed();
        assert!(!g.due(at(300)));
        g.changed(at(51));assert!(!g.due(at(79)));assert!(g.due(at(81)));
    }
    #[test]
    fn continuous_changes_have_a_deadline_and_failures_are_retried(){
        let t=Instant::now();let at=|s|t+Duration::from_secs(s);
        let mut g=Pending::new(Policy::default()).unwrap();
        for sec in (0..120).step_by(5){g.changed(at(sec));assert!(!g.due(at(sec)));}
        g.changed(at(120));assert!(g.due(at(120)));
        g.attempted(at(120));assert!(!g.due(at(149)));assert!(g.due(at(150)));
        g.attempted(at(150));g.completed();assert!(!g.due(at(600)));
    }
    #[test]
    fn browse_snapshot_ttl_expiry_and_auto_eviction(){
        let limits=BrowseSnapshotLimits{
            ttl:Duration::from_secs(30),
            ..BrowseSnapshotLimits::default()
        };
        let mut cache=BrowseSnapshotCache::new(limits).unwrap();
        let t0=Instant::now();
        let k=key(1,2,3,1);
        let d=digest('a');
        let out=cache.insert(k,d.clone(),1_700_000_000_000,64,4096,false,None,"snap-1",t0).unwrap();
        assert!(out.is_cached());
        assert_eq!(cache.len(),1);
        assert_eq!(cache.total_bytes(),4096);

        // Alive before TTL.
        let hit=cache.get(&k,Some(&d),t0+Duration::from_secs(29)).unwrap();
        assert_eq!(*hit.payload(),"snap-1");
        assert!(hit.remaining_ms(t0+Duration::from_secs(29)).unwrap()>0);

        // Expired at exact TTL boundary and evicted automatically.
        assert!(cache.get(&k,Some(&d),t0+Duration::from_secs(30)).is_none());
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(),0);
        assert_eq!(cache.stats().expired_evictions,1);
    }
    #[test]
    fn browse_snapshot_row_and_byte_cap_eviction_and_bounded_degradation(){
        let limits=BrowseSnapshotLimits{
            ttl:Duration::from_secs(60),
            max_entries:2,
            max_rows_per_snapshot:500,
            max_bytes_per_snapshot:8*1024,
            max_total_bytes:12*1024,
        };
        let mut cache=BrowseSnapshotCache::new(limits).unwrap();
        let t0=Instant::now();

        // Over row cap -> bypassed, never cached, degraded_reason = RowCapExceeded.
        let k_rows=key(1,1,1,1);
        let over_rows=cache.insert(k_rows,digest('a'),1_700_000_000_000,501,2048,false,None,"too-many-rows",t0).unwrap();
        assert!(matches!(
            over_rows,
            BrowseInsertOutcome::BypassedOverBudget{reason:BrowseDegradedReason::RowCapExceeded,ref meta}
            if meta.truncated && meta.degraded_reason==Some(BrowseDegradedReason::RowCapExceeded)
        ));
        assert!(cache.is_empty());
        assert_eq!(cache.total_bytes(),0);

        // Over per-snapshot byte cap -> bypassed, never cached, degraded_reason = MemoryCapExceeded.
        let k_bytes=key(1,1,2,1);
        let over_bytes=cache.insert(k_bytes,digest('b'),1_700_000_000_000,100,8*1024+1,false,None,"too-many-bytes",t0).unwrap();
        assert!(matches!(
            over_bytes,
            BrowseInsertOutcome::BypassedOverBudget{reason:BrowseDegradedReason::MemoryCapExceeded,ref meta}
            if meta.truncated && meta.degraded_reason==Some(BrowseDegradedReason::MemoryCapExceeded)
        ));
        assert!(cache.is_empty());

        // Caller-bounded truncated snapshot fits and preserves explicit degradation metadata.
        let k_trunc=key(1,1,3,1);
        let trunc=cache.insert(
            k_trunc,
            digest('c'),
            1_700_000_000_000,
            500,
            6*1024,
            true,
            Some(BrowseDegradedReason::LowMemoryFallback),
            "bounded-trunc",
            t0,
        ).unwrap();
        assert!(trunc.is_cached());
        let hit=cache.get(&k_trunc,Some(&digest('c')),t0).unwrap();
        assert!(hit.truncated());
        assert_eq!(hit.degraded_reason(),Some(BrowseDegradedReason::LowMemoryFallback));

        // Second 6 KiB entry fits within 12 KiB total cap.
        let k2=key(1,2,3,1);
        assert!(cache.insert(k2,digest('d'),1_700_000_000_001,200,6*1024,false,None,"snap-2",t0).unwrap().is_cached());
        assert_eq!(cache.len(),2);
        assert_eq!(cache.total_bytes(),12*1024);

        // Touch k_trunc so k2 becomes LRU; inserting k3 (7 KiB) must evict k2 (total 6+7=13 > 12 -> evicts k_trunc too!).
        assert!(cache.get(&k_trunc,Some(&digest('c')),t0).is_some());
        let k3=key(1,3,3,1);
        assert!(cache.insert(k3,digest('e'),1_700_000_000_002,100,7*1024,false,None,"snap-3",t0).unwrap().is_cached());
        assert!(cache.get(&k2,None,t0).is_none());
        assert!(cache.get(&k_trunc,None,t0).is_none());
        assert_eq!(*cache.get(&k3,Some(&digest('e')),t0).unwrap().payload(),"snap-3");
        assert_eq!(cache.total_bytes(),7*1024);
        assert!(cache.stats().capacity_evictions>=2);
    }
    #[test]
    fn browse_snapshot_isolates_owner_workspace_scope_epoch_and_cursor_digest(){
        let mut cache=BrowseSnapshotCache::with_defaults();
        let t0=Instant::now();
        let k=key(1,2,3,10);
        let d=digest('a');
        assert!(cache.insert(k,d.clone(),1_700_000_000_000,10,1024,false,None,"owner1-ws2-scope3-ep10",t0).unwrap().is_cached());

        // Different owner, workspace, scope, or epoch must all miss.
        assert!(cache.get(&key(9,2,3,10),Some(&d),t0).is_none());
        assert!(cache.get(&key(1,9,3,10),Some(&d),t0).is_none());
        assert!(cache.get(&key(1,2,9,10),Some(&d),t0).is_none());
        assert!(cache.get(&key(1,2,3,11),Some(&d),t0).is_none());

        // Exact key with wrong cursor digest must be rejected and counted.
        assert!(cache.get(&k,Some(&digest('b')),t0).is_none());
        assert_eq!(cache.stats().cursor_rejects,1);

        // Exact key with exact cursor digest hits.
        assert_eq!(*cache.get(&k,Some(&d),t0).unwrap().payload(),"owner1-ws2-scope3-ep10");

        // Inserting a newer epoch for the same (owner, workspace, scope) replaces the stale epoch.
        let k_new=key(1,2,3,11);
        assert!(cache.insert(k_new,digest('c'),1_700_000_000_500,12,1500,false,None,"ep11",t0).unwrap().is_cached());
        assert!(cache.get(&k,Some(&d),t0).is_none());
        assert_eq!(cache.len(),1);
        assert_eq!(cache.total_bytes(),1500);
        assert_eq!(cache.stats().epoch_replacements,1);
        assert!(cache.insert(k,d,1_700_000_000_100,10,1024,false,None,"late ep10",t0).is_err());
        assert_eq!(*cache.get(&k_new,Some(&digest('c')),t0).unwrap().payload(),"ep11");
        assert_eq!(cache.total_bytes(),1500);
        assert_eq!(cache.stats().epoch_replacements,1);
    }
    #[test]
    fn browse_snapshot_explicit_refresh_and_workspace_invalidation(){
        let mut cache=BrowseSnapshotCache::with_defaults();
        let t0=Instant::now();
        let k_hist=key(1,10,1,1);
        let k_rec=key(1,10,2,1);
        let k_other_ws=key(1,20,1,1);
        cache.insert(k_hist,digest('a'),1_700_000_000_000,10,1000,false,None,"hist-a",t0).unwrap();
        cache.insert(k_rec,digest('b'),1_700_000_000_000,5,500,false,None,"rec-a",t0).unwrap();
        cache.insert(k_other_ws,digest('c'),1_700_000_000_000,7,700,false,None,"hist-b",t0).unwrap();

        // Explicit refresh on one scope invalidates only that scope.
        assert_eq!(cache.invalidate_scope([1;32],[10;32],[1;32]),1);
        assert!(cache.get(&k_hist,None,t0).is_none());
        assert!(cache.get(&k_rec,None,t0).is_some());
        assert!(cache.get(&k_other_ws,None,t0).is_some());

        // Switching/closing workspace invalidates all scopes for that workspace only.
        assert_eq!(cache.invalidate_workspace([1;32],[10;32]),1);
        assert!(cache.get(&k_rec,None,t0).is_none());
        assert!(cache.get(&k_other_ws,None,t0).is_some());
        assert_eq!(cache.total_bytes(),700);
    }
    #[test]
    fn browse_snapshot_rejects_invalid_keys_and_digests(){
        let mut cache=BrowseSnapshotCache::<&str>::with_defaults();
        let t0=Instant::now();
        assert!(BrowseSnapshotKey::new([0;32],[1;32],[1;32],1).is_err());
        assert!(BrowseSnapshotKey::new([1;32],[0;32],[1;32],1).is_err());
        assert!(BrowseSnapshotKey::new([1;32],[1;32],[0;32],1).is_err());
        assert!(BrowseSnapshotKey::new([1;32],[1;32],[1;32],0).is_err());
        // Zero digest or non-hex digest rejected.
        assert!(cache.insert(key(1,2,3,1),digest('0'),1000,1,64,false,None,"x",t0).is_err());
        assert!(cache.insert(key(1,2,3,1),"short".into(),1000,1,64,false,None,"x",t0).is_err());
        assert!(cache.insert(key(1,2,3,1),digest('a'),1000,1,64,false,Some(BrowseDegradedReason::RowCapExceeded),"x",t0).is_err());
        assert!(BrowseSnapshotLimits{max_total_bytes:100,max_bytes_per_snapshot:200,..BrowseSnapshotLimits::default()}.validate().is_err());
    }
}
