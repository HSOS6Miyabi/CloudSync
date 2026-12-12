//! Inherited anonymous pipes connecting the native server to its parent indexer.
//! The request payload is JSON; response payloads are transmitted as raw bytes.
use anyhow::{ensure, Context, Result};
use std::{
    collections::HashMap,
    io::{Read, Write},
    sync::{Arc, Mutex, atomic::{AtomicU64, Ordering}, mpsc},
    time::Duration,
};
use tokio::sync::{Semaphore, oneshot, watch};

const MAX_REQUEST: usize = 1024 * 1024;
const MAX_RESPONSE: usize = 8 * 1024 * 1024;
const SLOTS: usize = 8;

pub(crate) struct Reply {
    pub status: axum::http::StatusCode,
    pub mime: Option<&'static str>,
    pub bytes: Vec<u8>,
}

type Pending = Arc<Mutex<HashMap<u64, oneshot::Sender<Reply>>>>;

pub(crate) struct Pipe {
    outgoing: mpsc::SyncSender<Vec<u8>>,
    pending: Pending,
    closed: watch::Sender<bool>,
    sequence: AtomicU64,
    slots: Semaphore,
}

fn close(closed: &watch::Sender<bool>, pending: &Pending) {
    closed.send_replace(true);
    if let Ok(mut pending) = pending.lock() {
        pending.clear();
    }
}

fn write_frame(writer: &mut impl Write, frame: &[u8]) -> Result<()> {
    writer.write_all(&u32::try_from(frame.len())?.to_le_bytes())?;
    writer.write_all(frame)?;
    writer.flush()?;
    Ok(())
}

fn read_reply(reader: &mut impl Read) -> Result<(u64, Reply)> {
    let mut length = [0; 4];
    reader.read_exact(&mut length)?;
    let length = u32::from_le_bytes(length) as usize;
    ensure!((11..=MAX_RESPONSE + 11).contains(&length), "invalid indexer response length");
    let mut header = [0; 11];
    reader.read_exact(&mut header)?;
    let id = u64::from_le_bytes(header[..8].try_into()?);
    let status = axum::http::StatusCode::from_u16(u16::from_le_bytes(header[8..10].try_into()?))?;
    let mime = match header[10] {
        0 => None,
        1 => Some("application/json"),
        2 => Some("image/png"),
        3 => Some("image/jpeg"),
        _ => anyhow::bail!("invalid indexer response type"),
    };
    let mut bytes = vec![0; length - header.len()];
    reader.read_exact(&mut bytes)?;
    Ok((id, Reply { status, mime, bytes }))
}

impl Pipe {
    pub(crate) fn new() -> Result<Self> {
        Self::with_streams(std::io::stdin(), std::io::stdout())
    }

    fn with_streams(mut input: impl Read + Send + 'static, mut output: impl Write + Send + 'static) -> Result<Self> {
        let (outgoing, receiver) = mpsc::sync_channel::<Vec<u8>>(SLOTS);
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let (closed, _) = watch::channel(false);
        let read_pending = pending.clone();
        let read_closed = closed.clone();
        std::thread::Builder::new().name("indexer-pipe-reader".into()).spawn(move || {
            while let Ok((id, reply)) = read_reply(&mut input) {
                let sender = read_pending.lock().ok().and_then(|mut p| p.remove(&id));
                if let Some(sender) = sender {
                    let _ = sender.send(reply);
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
        Ok(Self { outgoing, pending, closed, sequence: AtomicU64::new(1), slots: Semaphore::new(SLOTS) })
    }

    pub(crate) async fn call(&self, operation: &str, params: serde_json::Value, limit: usize) -> Result<Reply> {
        let _slot = self.slots.try_acquire().context("document indexer is busy")?;
        ensure!(!*self.closed.borrow(), "document indexer pipe is closed");
        let id = self.sequence.fetch_add(1, Ordering::Relaxed);
        let json = serde_json::to_vec(&serde_json::json!({"operation": operation, "params": params}))?;
        ensure!(json.len() <= MAX_REQUEST - 8, "document indexer request too large");
        let mut frame = Vec::with_capacity(json.len() + 8);
        frame.extend_from_slice(&id.to_le_bytes());
        frame.extend_from_slice(&json);
        let (sender, receiver) = oneshot::channel();
        self.pending.lock().map_err(|_| anyhow::anyhow!("document indexer pipe unavailable"))?.insert(id, sender);
        // Remove an abandoned request when its HTTP caller disconnects or its deadline expires.
        struct Remove<'a>(&'a Pending, u64);
        impl Drop for Remove<'_> {
            fn drop(&mut self) {
                if let Ok(mut pending) = self.0.lock() {
                    pending.remove(&self.1);
                }
            }
        }
        let _remove = Remove(&self.pending, id);
        self.outgoing.try_send(frame).context("document indexer pipe unavailable")?;
        let reply = tokio::time::timeout(Duration::from_secs(20), receiver).await??;
        ensure!(reply.bytes.len() <= limit, "document indexer response too large");
        Ok(reply)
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
    fn binary_response_preserves_image_and_identifier() {
        let mut frame = 7u64.to_le_bytes().to_vec();
        frame.extend_from_slice(&200u16.to_le_bytes());
        frame.push(2);
        frame.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        let mut bytes = Vec::new();
        write_frame(&mut bytes, &frame).unwrap();
        let (id, reply) = read_reply(&mut bytes.as_slice()).unwrap();
        assert_eq!(id, 7);
        assert_eq!(reply.status, axum::http::StatusCode::OK);
        assert_eq!(reply.mime, Some("image/png"));
        assert_eq!(reply.bytes, b"\x89PNG\r\n\x1a\n");
        assert!(read_reply(&mut [255, 255, 255, 255].as_slice()).is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn concurrent_pipe_calls_route_out_of_order_replies() {
        use std::os::unix::net::UnixStream;
        let (client, mut parent) = UnixStream::pair().unwrap();
        let pipe = Pipe::with_streams(client.try_clone().unwrap(), client).unwrap();
        let responder = std::thread::spawn(move || {
            let mut ids = Vec::new();
            for _ in 0..2 {
                let mut size = [0; 4];
                parent.read_exact(&mut size).unwrap();
                let mut request = vec![0; u32::from_le_bytes(size) as usize];
                parent.read_exact(&mut request).unwrap();
                let id = u64::from_le_bytes(request[..8].try_into().unwrap());
                let value: serde_json::Value = serde_json::from_slice(&request[8..]).unwrap();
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
