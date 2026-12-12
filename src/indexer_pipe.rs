//! Inherited anonymous pipes connecting the native server to its parent indexer.
//! Small replies are inline; larger replies may refer to an owned shared-memory slot.
use crate::indexer_shared_memory::{self as shared, Reader};
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}, mpsc},
    time::Duration,
};
use tokio::sync::{oneshot, watch};

const MAX_REQUEST: usize = 1024 * 1024;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const SLOTS: usize = 8;
const SHARED_FLAG: u8 = 0x80;

pub(crate) struct Reply {
    pub status: axum::http::StatusCode,
    pub mime: Option<&'static str>,
    pub bytes: Vec<u8>,
}

struct PendingCall {
    sender: oneshot::Sender<Reply>,
    slot: Option<usize>,
    limit: usize,
}

#[derive(Default)]
struct Reservations {
    entries: HashMap<u64, PendingCall>,
    slots: [bool; shared::SLOTS],
}

impl Reservations {
    fn reserve(&mut self, id: u64, sender: oneshot::Sender<Reply>, limit: usize, mapped: bool) -> Result<Option<usize>> {
        ensure!(self.entries.len() < SLOTS, "document indexer is busy");
        ensure!(!self.entries.contains_key(&id), "duplicate request identifier");
        let slot = if mapped && limit >= shared::THRESHOLD {
            self.slots.iter().position(|used| !used)
        } else { None };
        if let Some(slot) = slot {
            self.slots[slot] = true;
        }
        self.entries.insert(id, PendingCall { sender, slot, limit });
        Ok(slot)
    }

    fn remove(&mut self, id: u64) -> Option<PendingCall> {
        let call = self.entries.remove(&id)?;
        if let Some(slot) = call.slot {
            self.slots[slot] = false;
        }
        Some(call)
    }
}

type Pending = Arc<Mutex<Reservations>>;

pub(crate) struct Pipe {
    outgoing: mpsc::SyncSender<Vec<u8>>,
    pending: Pending,
    closed: watch::Sender<bool>,
    sequence: AtomicU64,
    mapped: bool,
}

fn close(closed: &watch::Sender<bool>, pending: &Pending) {
    closed.send_replace(true);
    if let Ok(mut pending) = pending.lock() {
        *pending = Reservations::default();
    }
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> Result<()> {
    writer.write_all(&u32::try_from(frame.len())?.to_le_bytes())?;
    writer.write_all(frame)?;
    writer.flush()?;
    Ok(())
}

struct Frame {
    id: u64,
    status: axum::http::StatusCode,
    mime: Option<&'static str>,
    payload: Payload,
}

enum Payload {
    Inline(Vec<u8>),
    Shared { slot: usize, length: usize },
}

fn read_frame(reader: &mut impl Read) -> Result<Frame> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    ensure!((11..=MAX_RESPONSE + 11).contains(&length), "invalid indexer response length");
    let mut header = [0; 11];
    reader.read_exact(&mut header)?;
    let id = u64::from_le_bytes(header[..8].try_into()?);
    let status = axum::http::StatusCode::from_u16(u16::from_le_bytes(header[8..10].try_into()?))?;
    let mime = match header[10] & !SHARED_FLAG {
        0 => None,
        1 => Some("application/json"),
        2 => Some("image/png"),
        3 => Some("image/jpeg"),
        _ => anyhow::bail!("invalid indexer response type"),
    };
    let payload = if header[10] & SHARED_FLAG != 0 {
        ensure!(length == 19, "invalid shared memory descriptor length");
        let mut descriptor = [0; 8];
        reader.read_exact(&mut descriptor)?;
        Payload::Shared {
            slot: u32::from_le_bytes(descriptor[..4].try_into()?) as usize,
            length: u32::from_le_bytes(descriptor[4..].try_into()?) as usize,
        }
    } else {
        let mut bytes = vec![0; length - header.len()];
        reader.read_exact(&mut bytes)?;
        Payload::Inline(bytes)
    };
    Ok(Frame { id, status, mime, payload })
}

fn deliver(frame: Frame, pending: &Pending, mapping: &mut Option<Reader>) -> Result<()> {
    let mut pending = pending.lock().map_err(|_| anyhow::anyhow!("document indexer pipe unavailable"))?;
    let call = pending.entries.get(&frame.id).context("unknown indexer response identifier")?;
    let bytes = match frame.payload {
        Payload::Inline(bytes) => bytes,
        Payload::Shared { slot, length } => {
            ensure!(call.slot == Some(slot) && length <= call.limit, "unexpected shared memory slot or length");
            mapping.as_mut().context("shared memory unavailable")?.consume(slot, frame.id, length)?
        }
    };
    ensure!(bytes.len() <= call.limit, "document indexer response too large");
    // Release the reservation only after the response has been consumed, even
    // if the original HTTP caller cancelled or timed out in the meantime.
    let call = pending.remove(frame.id).context("unknown indexer response identifier")?;
    let _ = call.sender.send(Reply { status: frame.status, mime: frame.mime, bytes });
    Ok(())
}

impl Pipe {
    pub(crate) fn new() -> Result<Self> {
        Self::with_streams(std::io::stdin(), std::io::stdout(), Reader::from_env())
    }

    fn with_streams(mut input: impl Read + Send + 'static, mut output: impl Write + Send + 'static, mut mapping: Option<Reader>) -> Result<Self> {
        let (outgoing, receiver) = mpsc::sync_channel::<Vec<u8>>(SLOTS);
        let pending: Pending = Arc::new(Mutex::new(Reservations::default()));
        let (closed, _) = watch::channel(false);
        let mapped = mapping.is_some();
        let read_pending = pending.clone();
        let read_closed = closed.clone();
        std::thread::Builder::new().name("indexer-pipe-reader".into()).spawn(move || {
            while let Ok(frame) = read_frame(&mut input) {
                if let Err(error) = deliver(frame, &read_pending, &mut mapping) {
                    eprintln!("DocumentIndexer IPC response: {error:#}");
                    break;
                }
            }
            close(&read_closed, &read_pending);
        })?;
        let write_pending = pending.clone();
        let write_closed = closed.clone();
        std::thread::Builder::new().name("indexer-pipe-writer".into()).spawn(move || {
            while let Ok(frame) = receiver.recv() {
                if *write_closed.borrow() || write_frame(&mut output, &frame).is_err() {
                    break;
                }
            }
            close(&write_closed, &write_pending);
        })?;
        Ok(Self { outgoing, pending, closed, sequence: AtomicU64::new(1), mapped })
    }

    pub(crate) async fn call(&self, operation: &str, params: serde_json::Value, limit: usize) -> Result<Reply> {
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        ensure!(id != 0 && id != u64::MAX, "request identifier exhausted");
        let (sender, receiver) = oneshot::channel();
        {
            let mut pending = self.pending.lock().map_err(|_| anyhow::anyhow!("document indexer pipe unavailable"))?;
            ensure!(!*self.closed.borrow(), "document indexer pipe is closed");
            let slot = pending.reserve(id, sender, limit.min(MAX_RESPONSE), self.mapped)?;
            let request = (|| -> Result<Vec<u8>> {
                let json = serde_json::to_vec(&serde_json::json!({
                    "operation": operation, "params": params, "shared_slot": slot
                }))?;
                ensure!(json.len() <= MAX_REQUEST - 8, "document indexer request too large");
                let mut frame = Vec::with_capacity(json.len() + 8);
                frame.extend_from_slice(&id.to_le_bytes());
                frame.extend_from_slice(&json);
                Ok(frame)
            })();
            if let Err(error) = request.and_then(|frame| self.outgoing.try_send(frame).context("document indexer pipe unavailable")) {
                pending.remove(id);
                return Err(error);
            }
        }
        // A timeout drops the receiving end, not the reservation. A late reply
        // must be consumed before its slot can be assigned to another request.
        Ok(tokio::time::timeout(Duration::from_secs(20), receiver).await??)
    }

    pub(crate) async fn wait_closed(&self) {
        let mut receiver = self.closed.subscribe();
        let _ = receiver.wait_for(|closed| *closed).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_frames_and_descriptor_bounds() {
        let mut frame = 7u64.to_le_bytes().to_vec();
        frame.extend_from_slice(&200u16.to_le_bytes());
        frame.push(2);
        frame.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &frame).unwrap();
        let frame = read_frame(&mut bytes.as_slice()).unwrap();
        assert_eq!(frame.id, 7);
        assert_eq!(frame.status, axum::http::StatusCode::OK);
        assert_eq!(frame.mime, Some("image/png"));
        assert!(matches!(frame.payload, Payload::Inline(data) if data == b"\x89PNG\r\n\x1a\n"));
        assert!(read_frame(&mut [255, 255, 255, 255].as_slice()).is_err());
        let mut descriptor = 8u64.to_le_bytes().to_vec();
        descriptor.extend_from_slice(&200u16.to_le_bytes());
        descriptor.push(SHARED_FLAG | 2);
        descriptor.extend_from_slice(&3u32.to_le_bytes());
        descriptor.extend_from_slice(&(shared::THRESHOLD as u32).to_le_bytes());
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &descriptor).unwrap();
        assert!(matches!(read_frame(&mut bytes.as_slice()).unwrap().payload,
            Payload::Shared { slot: 3, length: shared::THRESHOLD }));
        descriptor.pop();
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &descriptor).unwrap();
        assert!(read_frame(&mut bytes.as_slice()).is_err());
    }

    #[test]
    fn abandoned_calls_keep_reservations_until_reply() {
        let pending: Pending = Arc::new(Mutex::new(Reservations::default()));
        let mut receivers = Vec::new();
        for id in 1..=SLOTS as u64 {
            let (sender, receiver) = oneshot::channel();
            let slot = pending.lock().unwrap().reserve(id, sender, MAX_RESPONSE, true).unwrap();
            assert_eq!(slot, (id <= shared::SLOTS as u64).then_some(id as usize - 1));
            receivers.push(receiver);
        }
        drop(receivers);
        let (sender, _) = oneshot::channel();
        assert!(pending.lock().unwrap().reserve(9, sender, MAX_RESPONSE, true).is_err());
        let reply = Frame {
            id: 1, status: axum::http::StatusCode::OK, mime: None,
            payload: Payload::Inline(Vec::new()),
        };
        deliver(reply, &pending, &mut None).unwrap();
        let (sender, _) = oneshot::channel();
        assert_eq!(pending.lock().unwrap().reserve(9, sender, MAX_RESPONSE, true).unwrap(), Some(0));
        let reply = Frame {
            id: 9, status: axum::http::StatusCode::OK, mime: None,
            payload: Payload::Shared { slot: 1, length: shared::THRESHOLD },
        };
        assert!(deliver(reply, &pending, &mut None).is_err());
        assert!(pending.lock().unwrap().slots[0]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_pipe_calls_route_out_of_order_replies() {
        use std::os::unix::net::UnixStream;
        let (client, mut parent) = UnixStream::pair().unwrap();
        let pipe = Pipe::with_streams(client.try_clone().unwrap(), client, None).unwrap();
        let responder = std::thread::spawn(move || {
            let mut ids = Vec::new();
            for _ in 0..2 {
                let mut size = [0; 4];
                parent.read_exact(&mut size).unwrap();
                let mut request = vec![0; u32::from_le_bytes(size) as usize];
                parent.read_exact(&mut request).unwrap();
                let id = u64::from_le_bytes(request[..8].try_into().unwrap());
                let value: serde_json::Value = serde_json::from_slice(&request[8..]).unwrap();
                assert!(value["shared_slot"].is_null());
                ids.push((id, value["params"]["value"].as_str().unwrap().to_owned()));
            }
            for (id, value) in ids.into_iter().rev() {
                let mut response = id.to_le_bytes().to_vec();
                response.extend_from_slice(&200u16.to_le_bytes());
                response.push(1);
                response.extend_from_slice(value.as_bytes());
                write_frame(&mut parent, &response).unwrap();
            }
        });
        let (a, b) = tokio::join!(
            pipe.call("search", serde_json::json!({"value":"first"}), 64),
            pipe.call("search", serde_json::json!({"value":"second"}), 64)
        );
        assert_eq!(a.unwrap().bytes, b"first");
        assert_eq!(b.unwrap().bytes, b"second");
        responder.join().unwrap();
        tokio::time::timeout(Duration::from_secs(2), pipe.wait_closed()).await.unwrap();
    }
}
