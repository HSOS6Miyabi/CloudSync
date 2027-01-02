//! Crash-safe, metadata-only durable authority & receipt journal for single-pass
//! Serve WebDAV MOVE publication (OUT-22).
//!
//! Uses the shared `state.db` authority (`cloudsync_workspace_state`) with an
//! additive module schema version (`serve_webdav_ingress_move`, v1).
//! Unknown/armed outcomes are ALWAYS preserved and block subsequent blind retries
//! or blind stage deletion.
use cloudsync_store::remote_store::{DirectWebdavMoveWitness, DirectWebdavPublished};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, TransactionBehavior};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

const MODULE_NAME: &str = "serve_webdav_ingress_move";
const MODULE_VERSION: i64 = 1;
const PHASE_ARMED: &str = "armed";
const PHASE_COMMITTED: &str = "committed";

pub(crate) struct WebdavMoveJournal {
    conn: Mutex<Connection>,
    namespace: String,
}

pub(crate) struct ArmedWebdavMove {
    id: String,
    target: String,
    stage: String,
}

impl WebdavMoveJournal {
    pub(crate) fn open(state_dir: &Path, namespace: &str) -> Result<Arc<Self>> {
        let state = state_dir.canonicalize()?;
        let mut conn = cloudsync_workspace_state::open(&state)?;
        cloudsync_workspace_state::ensure_schema(&mut conn, MODULE_NAME, MODULE_VERSION, |tx| {
            tx.execute_batch(
                "CREATE TABLE serve_webdav_move_v1(
                    id TEXT PRIMARY KEY,
                    namespace TEXT NOT NULL,
                    target TEXT NOT NULL,
                    stage TEXT NOT NULL,
                    logical_size INTEGER NOT NULL,
                    wire_size INTEGER NOT NULL,
                    wire_digest TEXT NOT NULL,
                    stage_strong_etag TEXT,
                    prior_observation TEXT NOT NULL,
                    published_strong_etag TEXT,
                    phase TEXT NOT NULL CHECK(phase IN ('armed','committed'))
                ) WITHOUT ROWID;
                CREATE UNIQUE INDEX serve_webdav_move_armed_target
                    ON serve_webdav_move_v1(namespace, target)
                    WHERE phase = 'armed';",
            )?;
            Ok(())
        })?;
        ensure!(
            conn.query_row("PRAGMA main.synchronous", [], |r| r.get::<_, i64>(0))? >= 2,
            "Serve WebDAV MOVE journal requires durable SQLite synchronous=FULL"
        );
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
            namespace: namespace.to_owned(),
        }))
    }

    /// Gate before staging or arming: any unresolved `armed` MOVE for this
    /// target holds immediately so unknown outcomes are never blindly retried
    /// or overwritten.
    pub(crate) fn gate(&self, target: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let armed: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM serve_webdav_move_v1 WHERE namespace=?1 AND target=?2 AND phase=?3)",
            params![&self.namespace, target, PHASE_ARMED],
            |r| r.get(0),
        )?;
        ensure!(
            !armed,
            "Serve WebDAV MOVE outcome unresolved (HOLD); preserve stage and target without blind retry"
        );
        Ok(())
    }

    /// Durably arm the exact MOVE witness BEFORE the HTTP `MOVE` request leaves
    /// this process. If the process crashes or the network outcome is unknown,
    /// the row remains `armed` and gates future attempts.
    pub(crate) fn arm(
        &self,
        witness: &DirectWebdavMoveWitness,
        logical_size: u64,
    ) -> Result<ArmedWebdavMove> {
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let armed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM serve_webdav_move_v1 WHERE namespace=?1 AND target=?2 AND phase=?3)",
            params![&self.namespace, &witness.target, PHASE_ARMED],
            |r| r.get(0),
        )?;
        ensure!(
            !armed,
            "Serve WebDAV MOVE outcome unresolved (HOLD); preserve stage and target without blind retry"
        );
        let id = cloudsync_base::model::new_id();
        tx.execute(
            "INSERT INTO serve_webdav_move_v1(
                id, namespace, target, stage, logical_size, wire_size, wire_digest,
                stage_strong_etag, prior_observation, published_strong_etag, phase
            ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,NULL,?10)",
            params![
                &id,
                &self.namespace,
                &witness.target,
                &witness.stage,
                i64::try_from(logical_size)?,
                i64::try_from(witness.size)?,
                &witness.digest,
                &witness.stage_strong_etag,
                &witness.prior_observation,
                PHASE_ARMED,
            ],
        )?;
        tx.commit()?;
        Ok(ArmedWebdavMove {
            id,
            target: witness.target.clone(),
            stage: witness.stage.clone(),
        })
    }

    /// Transition the exact armed MOVE receipt to `committed` ONLY after
    /// `direct_webdav_finish` has verified stage disappearance and exact full
    /// target readback.
    pub(crate) fn commit(
        &self,
        armed: ArmedWebdavMove,
        published: &DirectWebdavPublished,
    ) -> Result<()> {
        ensure!(
            published.target() == armed.target,
            "Serve WebDAV MOVE commit target mismatch"
        );
        let mut conn = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let updated = tx.execute(
            "UPDATE serve_webdav_move_v1
             SET phase=?1, published_strong_etag=?2
             WHERE id=?3 AND namespace=?4 AND target=?5 AND stage=?6
               AND wire_size=?7 AND wire_digest=?8 AND phase=?9",
            params![
                PHASE_COMMITTED,
                published.strong_etag(),
                &armed.id,
                &self.namespace,
                &armed.target,
                &armed.stage,
                i64::try_from(published.stamp.size)?,
                published.digest(),
                PHASE_ARMED,
            ],
        )?;
        ensure!(
            updated == 1,
            "Serve WebDAV MOVE armed receipt missing or modified before commit"
        );
        tx.commit()?;
        Ok(())
    }
}
