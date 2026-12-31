//! One borrowed native FETCH_DATA slice. Native code owns the request,
//! normalizes offsets and commits only successfully delivered CfExecute bytes.
use super::{c_void, cs_report_hydration_progress, Duration, Result};
use std::{cell::RefCell, collections::BTreeMap};

struct Prefix {
    start: u64,
    end: u64,
    cursor: u64,
    // At most one high-water mark per disjoint part, independent of the
    // number of HTTP frames, interrupted GETs and fallback retries.
    parts: BTreeMap<u64, u64>,
}

impl Prefix {
    fn new(start: u64, len: u32) -> Self {
        Self {
            start,
            end: start + u64::from(len),
            cursor: start,
            parts: BTreeMap::new(),
        }
    }

    fn observe(&mut self, at: u64, bytes: usize) -> Option<u64> {
        let stop = at.checked_add(bytes as u64)?;
        if at < self.start || stop > self.end || bytes == 0 || stop <= self.cursor {
            return None;
        }
        let high = self.parts.entry(at).or_default();
        *high = (*high).max(stop);
        let mut next = self.cursor;
        for (&begin, &end) in &self.parts {
            if begin > next {
                break;
            }
            // The end of a native read belongs to verified delivery. Retain
            // the last intermediate position during a final revision check.
            if end < self.end {
                next = next.max(end);
            }
        }
        if next <= self.cursor {
            return None;
        }
        self.cursor = next;
        Some(next)
    }
}

pub(super) struct Read {
    request: *const c_void,
    prefix: RefCell<Prefix>,
}

impl Read {
    fn publish(&self, cursor: u64) {
        // Both calls are polled serially on the borrowing coroutine's owner.
        // No request pointer is stored in a spawned task or a worker thread.
        unsafe { cs_report_hydration_progress(self.request, cursor, 0) }
    }

    pub(super) fn received(&self, at: u64, bytes: usize) {
        let next = self.prefix.borrow_mut().observe(at, bytes);
        if let Some(cursor) = next {
            self.publish(cursor);
        }
    }
}

pub(super) fn run(
    request: *const c_void,
    offset: u64,
    len: u32,
    read: impl FnOnce(&Read) -> Result<()>,
) -> Result<()> {
    let meter = Read {
        request,
        prefix: RefCell::new(Prefix::new(offset, len)),
    };
    cloudsync_transfer_io::with_heartbeat(
        Duration::from_secs(10),
        || read(&meter),
        || meter.publish(meter.prefix.borrow().cursor),
    )
}

#[cfg(test)]
mod tests {
    use super::Prefix;

    #[test]
    fn hydration_range_reorders_retries_and_reserves_delivery() {
        let mut p = Prefix::new(512, 256);
        assert_eq!(p.observe(640, 64), None);
        assert_eq!(p.observe(512, 36), Some(548));
        assert_eq!(p.observe(512, 12), None);
        assert_eq!(p.observe(512, 128), Some(704));
        assert_eq!(p.observe(640, 64), None);
        // An ordinary GET fallback overlaps the earlier partial response.
        assert_eq!(p.observe(512, 200), Some(712));
        assert_eq!(p.observe(512, 256), None);
        assert_eq!(p.cursor, 712);
    }

    #[test]
    fn hydration_range_heartbeat_cannot_fill_a_hole_or_count_a_file_prefix() {
        let mut p = Prefix::new(4096, 64);
        assert_eq!(p.observe(0, 4128), None);
        assert_eq!(p.observe(4096, 65), None);
        assert_eq!(p.observe(4112, 48), None);
        assert_eq!(p.observe(u64::MAX, 1), None);
        assert_eq!(p.cursor, 4096);
        assert_eq!(p.observe(4096, 16), Some(4112));
    }
}
