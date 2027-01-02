//! Incremental structured event bus for `/_cloudsync/sync/v1/workspaces/{id}/events`.
//!
//! Decoupled from Windows IPC pipes and shell notifications. Keeps a bounded
//! ring buffer so reconnecting clients can replay missed events by sequence
//! number, or fall back to fetching a fresh snapshot on gap or generation change.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};
use tokio::sync::broadcast;

const DEFAULT_BUFFER_LEN: usize = 512;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SyncEvent {
    pub sequence: u64,
    pub generation: String,
    pub workspace_id: String,
    pub kind: String,
    pub timestamp: u64,
    pub payload: Value,
}

#[derive(Debug)]
pub enum ReplayResult {
    Events(Vec<SyncEvent>),
    Gap {
        oldest_available: u64,
        latest: u64,
    },
}

struct BusInner {
    sequence: u64,
    ring: VecDeque<SyncEvent>,
    max_len: usize,
}

#[derive(Clone)]
pub struct EventBus {
    workspace_id: String,
    generation: String,
    inner: Arc<Mutex<BusInner>>,
    tx: broadcast::Sender<SyncEvent>,
}

impl EventBus {
    pub fn new(workspace_id: String, generation: String) -> Self {
        Self::with_capacity(workspace_id, generation, DEFAULT_BUFFER_LEN)
    }

    pub fn with_capacity(workspace_id: String, generation: String, max_len: usize) -> Self {
        let cap = max_len.max(16);
        let (tx, _) = broadcast::channel(cap);
        Self {
            workspace_id,
            generation,
            inner: Arc::new(Mutex::new(BusInner {
                sequence: 0,
                ring: VecDeque::with_capacity(cap),
                max_len: cap,
            })),
            tx,
        }
    }

    pub fn workspace_id(&self) -> &str {
        &self.workspace_id
    }

    pub fn generation(&self) -> &str {
        &self.generation
    }

    pub fn current_sequence(&self) -> u64 {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .sequence
    }

    pub fn publish(&self, kind: impl Into<String>, payload: Value) -> SyncEvent {
        let event = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.sequence = inner.sequence.saturating_add(1);
            let ev = SyncEvent {
                sequence: inner.sequence,
                generation: self.generation.clone(),
                workspace_id: self.workspace_id.clone(),
                kind: kind.into(),
                timestamp: super::workspace::now_unix_secs(),
                payload,
            };
            if inner.ring.len() == inner.max_len {
                inner.ring.pop_front();
            }
            inner.ring.push_back(ev.clone());
            ev
        };
        let _ = self.tx.send(event.clone());
        event
    }

    pub fn subscribe(&self) -> broadcast::Receiver<SyncEvent> {
        self.tx.subscribe()
    }

    /// Replay events strictly after `after`. If `after` precedes the oldest
    /// buffered event (when the ring has evicted entries), returns `Gap` so
    /// the client knows to fetch a fresh snapshot.
    pub fn replay_after(&self, after: u64) -> ReplayResult {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if after == inner.sequence {
            return ReplayResult::Events(Vec::new());
        }
        let Some(oldest) = inner.ring.front().map(|e| e.sequence) else {
            return ReplayResult::Events(Vec::new());
        };
        if after > inner.sequence {
            return ReplayResult::Gap {
                oldest_available: oldest,
                latest: inner.sequence,
            };
        }
        if after + 1 < oldest {
            return ReplayResult::Gap {
                oldest_available: oldest,
                latest: inner.sequence,
            };
        }
        let events = inner
            .ring
            .iter()
            .filter(|e| e.sequence > after)
            .cloned()
            .collect();
        ReplayResult::Events(events)
    }
}
