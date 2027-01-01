//! Parallel transport, ordered consumption. Each worker gets an independent
//! byte interval. Hashing, decoding and final publication stay with the owner.
//! Generic reads use an absolute byte offset and a positive byte count for
//! the half-open interval [start, start + len); consumption follows offset order.
//! MIN_RANGE/MAX_RANGE bound the planned step, not the final short interval.
use anyhow::{ensure, Result};
use cloudsync_transfer_io::{batch, wait};

pub(crate) const MAX_RANGE: u64 = 4 << 20;
const MIN_RANGE: u64 = 256 << 10;

pub(crate) fn ordered_ranges<B: AsRef<[u8]> + Send>(
    start: u64,
    len: u64,
    workers: usize,
    read: impl Fn(u64, usize) -> Result<B> + Sync,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    let step = len
        .div_ceil(workers.max(1) as u64)
        .clamp(MIN_RANGE, MAX_RANGE);
    ordered_parts(start, len, workers, step, read, |part| {
        consume(part.as_ref())
    })
}

/// Only read-only GETs may be repeated after the peer requests drain.
/// The sockets share a reactor. Consumption and hashing remain ordered.
/// A later invalid row or consumer error can follow earlier successful
/// consumption, including within the same window. The consumer owns rollback
/// or disposal of partial output; this is not a whole-stream retry boundary.
#[doc(hidden)] pub fn ordered_async_ranges<F: std::future::Future<Output = Result<Vec<u8>>>>(
    start: u64,
    len: u64,
    workers: usize,
    read: impl Fn(u64, usize) -> F,
    mut consume: impl FnMut(&[u8]) -> Result<()>,
) -> Result<()> {
    use super::backoff::{self, Axis};
    ensure!(
        (1..=16).contains(&workers) && start.checked_add(len).is_some(),
        "invalid range window"
    );
    if len == 0 {
        return Ok(());
    }
    let step = len.div_ceil(workers as u64).clamp(MIN_RANGE, MAX_RANGE);
    let mut width = workers;
    let mut offset = 0;
    while offset < len {
        let count = (len - offset).div_ceil(step).min(width as u64) as usize;
        let range = |i: usize| {
            let at = offset + step * i as u64;
            (start + at, step.min(len - at) as usize)
        };
        let mut rows = wait(futures_util::future::join_all((0..count).map(|i| {
            let (at, n) = range(i);
            read(at, n)
        })));
        if let Some(i) = rows
            .iter()
            .position(|r| r.as_ref().is_err_and(|e| !backoff::transient(e)))
        {
            return Err(rows.swap_remove(i).unwrap_err());
        }
        if rows.iter().any(Result::is_err) && count > 1 {
            backoff::pressure(Axis::Parts, rows.iter().filter(|r| r.is_err()).count());
            width = 1;
            for (index, row) in rows.iter_mut().enumerate() {
                if row.is_err() {
                    let (at, n) = range(index);
                    *row = wait(read(at, n));
                    if let Err(e) = &*row {
                        backoff::observe(e, Axis::Parts);
                        break;
                    }
                }
            }
        }
        for row in rows {
            let bytes = row?;
            ensure!(
                bytes.len() as u64 == step.min(len - offset),
                "async range length differs"
            );
            consume(&bytes)?;
            offset += bytes.len() as u64;
        }
    }
    Ok(())
}

/// For adapters that must retain a transport receipt alongside each range.
/// Validate the entire read window before consuming it. Earlier windows and
/// earlier calls to the consumer may already have side effects on error.
#[doc(hidden)] pub fn ordered_parts<B: AsRef<[u8]> + Send>(
    start: u64,
    len: u64,
    workers: usize,
    max_range: u64,
    read: impl Fn(u64, usize) -> Result<B> + Sync,
    mut consume: impl FnMut(B) -> Result<()>,
) -> Result<()> {
    ensure!(
        (MIN_RANGE..=MAX_RANGE).contains(&max_range),
        "invalid range geometry"
    );
    ensure!(
        (1..=16).contains(&workers) && start.checked_add(len).is_some(),
        "invalid range plan"
    );
    if len == 0 {
        return Ok(());
    }
    let step = max_range; // receipt geometry is fixed by the caller
    let width = (len.div_ceil(step).min(workers as u64)) as usize;
    let mut offset = 0;
    while offset < len {
        let count = (len - offset).div_ceil(step).min(width as u64) as usize;
        let get = |i: usize| {
            let at = offset + step * i as u64;
            let n = step.min(len - at) as usize;
            let body = read(start + at, n)?;
            ensure!(body.as_ref().len() == n, "partial response length differs");
            Ok::<_, anyhow::Error>(body)
        };
        // Indexed collection preserves order and validates all read results
        // before consumption of this window. Only the caller can decide whether
        // discarded or rolled-back output permits a full-body retry.
        let batch = batch((0..count).collect(), get)
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .inspect_err(|e| {
                if count > 1 {
                    super::backoff::observe(e, super::backoff::Axis::Parts)
                }
            })?;
        for body in batch {
            let bytes = body.as_ref().len();
            consume(body)?;
            offset += bytes as u64;
        }
    }
    Ok(())
}

/// Attempt a parallel full download. The caller binds the request to the
/// current revision and checks its digest before publishing the destination.
/// Returning false means no bytes were delivered, so single-stream fallback
/// is still safe even when the destination is a hash writer.
/// Unlike the generic readers above, the HTTP request callback receives an
/// absolute start and an inclusive end, matching the Range header.
#[doc(hidden)] pub fn try_http_ranges(
    size: u64,
    request: impl Fn(u64, u64) -> Result<cloudsync_transfer_io::http::Response> + Sync,
    mut write: impl FnMut(&[u8]) -> Result<()>,
) -> Result<bool> {
    use reqwest::{header, StatusCode};
    use std::io::Read;
    #[derive(Debug)]
    struct Ignored;
    impl std::fmt::Display for Ignored {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("range not honored")
        }
    }
    impl std::error::Error for Ignored {}
    let workers = super::threads_for(size);
    if workers < 2 {
        return Ok(false);
    }
    let mut started = false;
    let result = ordered_ranges(
        0,
        size,
        workers,
        |offset, len| {
            let end = offset + len as u64 - 1;
            let response = request(offset, end)?;
            if response.status() == StatusCode::OK {
                return Err(Ignored.into());
            }
            if matches!(response.status().as_u16(), 408 | 429 | 502 | 503 | 504) {
                return Err(super::backoff::NetworkPressure.into());
            }
            ensure!(
                response.status() == StatusCode::PARTIAL_CONTENT,
                "range download rejected"
            );
            let h = response.headers();
            let mut ranges = h.get_all(header::CONTENT_RANGE).iter();
            let expected = format!("bytes {offset}-{end}/{size}");
            ensure!(
                ranges.next().and_then(|s| s.to_str().ok()) == Some(expected.as_str())
                    && ranges.next().is_none(),
                "unexpected download range"
            );
            let mut lengths = h.get_all(header::CONTENT_LENGTH).iter();
            if let Some(length) = lengths.next() {
                ensure!(
                    length.to_str().ok().and_then(|s| s.parse::<usize>().ok()) == Some(len)
                        && lengths.next().is_none(),
                    "unexpected range length"
                );
            }
            ensure!(
                h.get_all(header::CONTENT_ENCODING)
                    .iter()
                    .all(|s| s == "identity"),
                "unexpected range encoding"
            );
            let mut body = Vec::with_capacity(len);
            response
                .take(len as u64 + 1)
                .read_to_end(&mut body)
                .map_err(|_| anyhow::anyhow!("range body interrupted"))?;
            Ok(body)
        },
        |bytes| {
            started = true;
            write(bytes)
        },
    );
    match result {
        Ok(()) => Ok(true),
        Err(e) if !started && e.is::<Ignored>() => Ok(false),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_order_and_short_body() {
        let mut next = 13;
        let len = 9 * MAX_RANGE + 3;
        ordered_ranges(
            13,
            len,
            3,
            |at, n| Ok(vec![at as u8; n]),
            |data| {
                ensure!(data[0] == next as u8, "out of order");
                next += data.len() as u64;
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(next, 13 + len);
        assert!(ordered_ranges(
            1,
            3,
            2,
            |_, _| Ok(vec![0u8; 2]),
            |_| panic!("short body delivered")
        )
        .is_err());
        assert!(ordered_ranges(u64::MAX, 1, 2, |_, _| Ok(vec![0u8; 1]), |_| Ok(())).is_err());
    }
}
