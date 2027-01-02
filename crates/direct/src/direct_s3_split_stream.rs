//! Stream physical members in manifest order, with one bounded queue per
//! active file. Dropping a reader cancels all pending GETs on the owner.
use super::*;
use std::collections::VecDeque;
use std::future::poll_fn;
use std::task::Poll;
use futures_util::future::LocalBoxFuture;
use tokio::sync::mpsc;
use cloudsync_transfer_io::{task,wait};

struct Slice(Vec<u8>, VerifiedRangeWireReceipt);
impl AsRef<[u8]> for Slice {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

struct Pending {
    rx: mpsc::Receiver<Slice>,
    worker: Option<LocalBoxFuture<'static, Result<()>>>,
    outcome: Option<Result<()>>,
}

fn read_member(
    op: Operator,
    security:ConnectionSecurity,
    runtime: Arc<tokio::runtime::Runtime>,
    part: RemoteSplitMemberObject,
    tx: mpsc::Sender<Slice>,
) -> Result<()> {
    let mut digest = blake3::Hasher::new();
    let mut count = 0;
    ensure!(
        (1..=SPLIT_PART_MAX_BYTES).contains(&part.bytes),
        "bad Split V4 part size"
    );
    cloudsync_base::transfer::ordered_parts(
        0,
        part.bytes,
        cloudsync_base::transfer::threads_for(part.bytes),
        SPLIT_STREAM_RANGE_CHUNK_BYTES,
        |offset, n| {
            let (bytes, receipt) = s3_conditional_get_range_206_once(
                &op,
                security,
                &runtime,
                &part.s3_key,
                &part.etag,
                offset,
                n as u64,
                part.bytes,
                None,
                None,
            )?;
            Ok(Slice(bytes, receipt))
        },
        |chunk: Slice| {
            let single_range = part.bytes <= SPLIT_STREAM_RANGE_CHUNK_BYTES;
            if !single_range { digest.update(&chunk.0); }
            count += chunk.0.len() as u64;
            if count == part.bytes {
                ensure!(
                    if single_range { chunk.1.blake3_digest == part.blake3 }
                    else { digest.finalize().to_hex().as_str() == part.blake3 },
                    "Split V4 part {:?} digest mismatch",
                    part.index
                );
            }
            wait(tx.send(chunk))
                .map_err(|_| anyhow::anyhow!("split stream cancelled"))
        },
    )
}

pub(super) struct Reader {
    op: Operator,
    security:ConnectionSecurity,
    runtime: Arc<tokio::runtime::Runtime>,
    parts: std::vec::IntoIter<RemoteSplitMemberObject>,
    active: VecDeque<Pending>,
    receipts: Arc<Mutex<Vec<VerifiedRangeWireReceipt>>>,
    current: io::Cursor<Vec<u8>>,
}

impl Reader {
    pub(super) fn finished(&self) -> bool {
        self.parts.len() == 0 && self.active.is_empty()
            && self.current.position() == self.current.get_ref().len() as u64
    }

    pub(super) fn new(
        op: Operator,
        security:ConnectionSecurity,
        runtime: Arc<tokio::runtime::Runtime>,
        parts: Vec<RemoteSplitMemberObject>,
        receipts: Arc<Mutex<Vec<VerifiedRangeWireReceipt>>>,
    ) -> Self {
        Self {
            op,
            security,
            runtime,
            parts: parts.into_iter(),
            active: VecDeque::new(),
            receipts,
            current: io::Cursor::default(),
        }
    }
    fn fill(&mut self) -> io::Result<()> {
        while self.active.len() < cloudsync_base::transfer::limits().files {
            let Some(part) = self.parts.next() else { break };
            let (tx, rx) = mpsc::channel(1);
            let op = self.op.clone();
            let rt = self.runtime.clone();
            let security=self.security;
            let worker = task(move || read_member(op,security,rt,part,tx));
            self.active.push_back(Pending { rx, worker: Some(worker), outcome: None });
        }
        Ok(())
    }
}

impl Read for Reader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            let n = self.current.read(out)?;
            if n > 0 {
                return Ok(n);
            }
            self.fill()?;
            if self.active.is_empty() { return Ok(0); }
            // Poll each active member, but only drain the next manifest entry.
            // Each producer may get at most one output block ahead.
            let next = wait(poll_fn(|cx| {
                for member in &mut self.active {
                    if let Some(job) = member.worker.as_mut() {
                        if let Poll::Ready(result) = job.as_mut().poll(cx) {
                            member.worker = None;
                            member.outcome = Some(result);
                        }
                    }
                }
                let front = self.active.front_mut().expect("active member");
                match front.rx.poll_recv(cx) {
                    Poll::Ready(None) if front.worker.is_some() => Poll::Pending,
                    value => value,
                }
            }));
            if let Some(Slice(bytes, receipt)) = next {
                self.receipts
                    .lock()
                    .map_err(|_| io::Error::other("split receipts unavailable"))?
                    .push(receipt);
                self.current = io::Cursor::new(bytes);
            } else if let Some(done) = self.active.pop_front() {
                done.outcome.expect("producer closed").map_err(|error| {
                    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
                })?;
            }
        }
    }
}
