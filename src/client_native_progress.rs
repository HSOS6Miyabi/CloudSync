//! Pure, advisory accounting for an ordinary native CloudSync file transfer.
//! This is not wired into Client or Shell yet. A valid progress ledger says
//! nothing about a provider commit, baseline persistence, or file identity.
//! Future upload callers supply the missing indices from the qualified
//! server preparation response; ordinary downloads supply indices after
//! validated stage/local reuse. An acknowledgement means a successful chunk
//! response (upload) or validated stage write (download), never bytes read.
use crate::model::Manifest;

// The existing desktop JSON reader admits exact integer values through 2^53-1.
const MAX_PRESENTABLE_BYTES: u64 = (1u64 << 53) - 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Snapshot {
    pub(super) completed: u64,
    pub(super) total: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Acknowledge {
    Advanced(Snapshot),
    Unchanged,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Terminal {
    Complete(Snapshot),
    Error(Snapshot),
}

/// One attempt; an old attempt cannot acknowledge a new attempt's chunks.
/// Ownership/serialization and a coalesced presentation sink are the caller's
/// responsibility. This ledger never locks, emits events, or touches I/O.
#[derive(Debug)]
pub(super) struct Accounting<'a> {
    manifest: &'a Manifest,
    pending: Vec<bool>,
    completed: u64,
    closed: bool,
}

impl<'a> Accounting<'a> {
    /// Return None for non-presentable input without changing sync decisions.
    /// The complement of `missing` is already validated by the caller.
    /// No actual transfer exists when there are no missing chunks.
    pub(super) fn new(manifest: &'a Manifest, missing: &[usize]) -> Option<Self> {
        if manifest.size == 0 || manifest.size > MAX_PRESENTABLE_BYTES ||
            missing.is_empty() || !manifest.valid() || missing.len() > manifest.chunks.len() {
            return None;
        }
        let mut pending = Vec::new();
        // Advisory allocation failure should suppress display, not abort sync.
        pending.try_reserve_exact(manifest.chunks.len()).ok()?;
        pending.resize(manifest.chunks.len(), false);
        let mut remaining = 0u64;
        for &index in missing {
            let slot = pending.get_mut(index)?;
            if *slot { return None; }
            *slot = true;
            remaining = remaining.checked_add(u64::from(manifest.chunks[index].len))?;
        }
        let completed = manifest.size.checked_sub(remaining)?;
        Some(Self { manifest, pending, completed, closed: false })
    }

    /// A sink may emit a start at zero followed by this validated reuse basis.
    pub(super) fn snapshot(&self) -> Snapshot {
        Snapshot { completed: self.completed, total: self.manifest.size }
    }

    pub(super) fn acknowledge(&mut self, index: usize) -> Acknowledge {
        if self.closed { return Acknowledge::Unchanged; }
        let Some(slot) = self.pending.get_mut(index) else { return Acknowledge::Invalid; };
        if !*slot { return Acknowledge::Unchanged; }
        let Some(completed) = self.completed.checked_add(u64::from(self.manifest.chunks[index].len)) else {
            return Acknowledge::Invalid;
        };
        if completed > self.manifest.size { return Acknowledge::Invalid; }
        *slot = false;
        self.completed = completed;
        Acknowledge::Advanced(self.snapshot())
    }

    /// Only the external verified commit + local reconciliation caller may
    /// supply success. All chunk bytes ready is not itself completion.
    /// Closing twice never emits a second terminal; late acknowledgements
    /// are ignored. An accounting mismatch also cannot claim completion.
    pub(super) fn close(&mut self, verified_success: bool) -> Option<Terminal> {
        if self.closed { return None; }
        self.closed = true;
        let snapshot = self.snapshot();
        if verified_success && snapshot.completed == snapshot.total {
            Some(Terminal::Complete(snapshot))
        } else {
            Some(Terminal::Error(snapshot))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Chunk, digest};

    fn sample() -> Manifest {
        Manifest { size: 10, hash: digest(b"0123456789"), chunks: vec![
            Chunk { offset: 0, len: 2, hash: digest(b"01") },
            Chunk { offset: 2, len: 3, hash: digest(b"234") },
            Chunk { offset: 5, len: 5, hash: digest(b"56789") },
        ] }
    }
    fn snap(completed: u64) -> Snapshot { Snapshot { completed, total: 10 } }

    #[test]
    fn reused_basis_and_out_of_order_acks_never_double_count() {
        let manifest = sample();
        let mut ledger = Accounting::new(&manifest, &[2, 0]).unwrap();
        assert_eq!(ledger.snapshot(), snap(3));
        assert_eq!(ledger.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(ledger.acknowledge(2), Acknowledge::Advanced(snap(8)));
        assert_eq!(ledger.acknowledge(2), Acknowledge::Unchanged);
        assert_eq!(ledger.acknowledge(3), Acknowledge::Invalid);
        assert_eq!(ledger.snapshot(), snap(8));
        assert_eq!(ledger.acknowledge(0), Acknowledge::Advanced(snap(10)));
        assert_eq!(ledger.close(true), Some(Terminal::Complete(snap(10))));
        assert_eq!(ledger.close(true), None);
        assert_eq!(ledger.acknowledge(0), Acknowledge::Unchanged);
    }

    #[test]
    fn malformed_or_nonpresentable_inputs_suppress_advisory_ledger() {
        let manifest = sample();
        assert!(Accounting::new(&manifest, &[0, 0]).is_none());
        assert!(Accounting::new(&manifest, &[3]).is_none());
        assert!(Accounting::new(&manifest, &[]).is_none());
        let mut bad = sample(); bad.chunks[1].offset = 3;
        assert!(Accounting::new(&bad, &[0]).is_none());
        bad.size = MAX_PRESENTABLE_BYTES + 1;
        assert!(Accounting::new(&bad, &[0]).is_none());
        let empty = Manifest { size: 0, hash: digest(b""), chunks: vec![] };
        assert!(Accounting::new(&empty, &[]).is_none());
    }

    #[test]
    fn failure_or_incomplete_accounting_never_reports_complete() {
        let manifest = sample();
        let mut transport_done = Accounting::new(&manifest, &[0]).unwrap();
        assert_eq!(transport_done.acknowledge(0), Acknowledge::Advanced(snap(10)));
        assert_eq!(transport_done.close(false), Some(Terminal::Error(snap(10))));
        let mut partial = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(partial.acknowledge(0), Acknowledge::Advanced(snap(2)));
        assert_eq!(partial.close(true), Some(Terminal::Error(snap(2))));
        assert_eq!(partial.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(partial.close(false), None);
    }

    #[test]
    fn fresh_attempt_uses_new_verified_basis_not_old_progress() {
        let manifest = sample();
        let mut old = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(old.acknowledge(2), Acknowledge::Advanced(snap(5)));
        assert_eq!(old.close(false), Some(Terminal::Error(snap(5))));
        let mut fresh = Accounting::new(&manifest, &[0, 1, 2]).unwrap();
        assert_eq!(old.acknowledge(1), Acknowledge::Unchanged);
        assert_eq!(fresh.snapshot(), snap(0));
        assert_eq!(fresh.acknowledge(1), Acknowledge::Advanced(snap(3)));
        assert_eq!(fresh.close(false), Some(Terminal::Error(snap(3))));
    }
}
