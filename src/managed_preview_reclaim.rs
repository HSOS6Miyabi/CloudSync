//! Removes preview packs that no device can still need. Everything unknown
//! keeps the pack: an unreadable generation, a clock that moved, a changed file.
//! Only Preview packs of the local managed repository are ever considered.
//! A publisher cannot adopt a pack that is being removed: the name is the digest
//! of the pack, whose footer is sealed with a new random nonce in every build.
use super::*;
use crate::immutable_pack::PackInfo;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

const MAX_WAITING: usize = 65_536;
const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 24 * HOUR_MS;
/// A pack waits this long, over at least `MIN_RUNS` runs.
const WAIT_MS: u64 = 7 * DAY_MS;
const MIN_RUNS: u32 = 3;
/// Runs closer together than this count as one.
const RUN_GAP_MS: u64 = HOUR_MS;
/// One gap counts at most this much, so a clock that jumps forward cannot
/// stand in for the whole wait.
const GAP_CREDIT_MS: u64 = 3 * DAY_MS;
/// A longer gap is not plausible; the wait starts again.
const GAP_LIMIT_MS: u64 = 30 * DAY_MS;
const RUN_PACKS: usize = 256;
const RUN_BYTES: u64 = 256 * 1024 * 1024;

/// This device's record in the workspace state database. Without it every pack
/// waits again.
struct Record {
    /// Head of the last run. Later generations are compared with every waiting pack.
    head: u64,
    packs: BTreeMap<String, Waiting>,
}
struct Waiting {
    file_id: String,
    len: u64,
    /// Head when the pack was first seen unreferenced.
    head: u64,
    /// Last time that counted towards the wait.
    counted_ms: u64,
    waited_ms: u64,
    runs: u32,
}
impl Waiting {
    fn new(file_id: String, len: u64, head: u64, now: u64) -> Self {
        Self { file_id, len, head, counted_ms: now, waited_ms: 0, runs: 1 }
    }
    fn count(&mut self, head: u64, now: u64) {
        match now.checked_sub(self.counted_ms) {
            Some(gap) if gap <= GAP_LIMIT_MS => {
                if gap >= RUN_GAP_MS {
                    self.waited_ms += gap.min(GAP_CREDIT_MS);
                    self.runs = self.runs.saturating_add(1);
                    self.counted_ms = now;
                }
            }
            _ => *self = Self::new(std::mem::take(&mut self.file_id), self.len, head, now),
        }
    }
    fn due(&self, head: u64) -> bool {
        self.waited_ms >= WAIT_MS && self.runs >= MIN_RUNS && head > self.head
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Reclaimed {
    pub(super) packs: usize,
    pub(super) bytes: u64,
}

impl Pass<'_, '_> {
    fn manifest(&self, generation: u64) -> Result<Manifest> {
        immutable_pack::load_manifest(
            self.repo,
            &self.authority.binding_id,
            generation,
            &self.session.keys.manifest,
        )
    }
    fn open_record(&self) -> Result<Connection> {
        let mut db = cloudsync_workspace_state::open(&self.session.state)?;
        cloudsync_workspace_state::ensure_schema(&mut db, "preview_reclaim", 1, |tx| {
            tx.execute_batch(
                "CREATE TABLE preview_reclaim_repository(
                   repo_id TEXT PRIMARY KEY,directory_id TEXT NOT NULL,head INTEGER NOT NULL) WITHOUT ROWID;
                 CREATE TABLE preview_reclaim_pack(
                   repo_id TEXT NOT NULL,pack_id TEXT NOT NULL,file_id TEXT NOT NULL,len INTEGER NOT NULL,
                   head INTEGER NOT NULL,counted_ms INTEGER NOT NULL,waited_ms INTEGER NOT NULL,runs INTEGER NOT NULL,
                   PRIMARY KEY(repo_id,pack_id)) WITHOUT ROWID;",
            )?;
            Ok(())
        })?;
        Ok(db)
    }
    /// None for a repository this device has not recorded, or one that was
    /// replaced or went back since.
    fn read_record(&self, db: &Connection) -> Result<Option<Record>> {
        let repo_id = &self.session.profile.public.repo_id;
        let known: Option<(String, u64)> = db
            .query_row(
                "SELECT directory_id,head FROM preview_reclaim_repository WHERE repo_id=?1",
                [repo_id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((directory, head)) = known else { return Ok(None) };
        if directory != self.session.profile.repository_id || head > self.head.generation {
            return Ok(None);
        }
        let mut query = db.prepare(
            "SELECT pack_id,file_id,len,head,counted_ms,waited_ms,runs FROM preview_reclaim_pack WHERE repo_id=?1",
        )?;
        let packs = query
            .query_map([repo_id], |row| {
                let waiting = Waiting {
                    file_id: row.get(1)?,
                    len: row.get(2)?,
                    head: row.get(3)?,
                    counted_ms: row.get(4)?,
                    waited_ms: row.get(5)?,
                    runs: row.get(6)?,
                };
                Ok((row.get(0)?, waiting))
            })?
            .collect::<rusqlite::Result<_>>()?;
        Ok(Some(Record { head, packs }))
    }
    fn write_record(&self, db: &mut Connection, record: &Record) -> Result<()> {
        let repo_id = &self.session.profile.public.repo_id;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute("DELETE FROM preview_reclaim_pack WHERE repo_id=?1", [repo_id])?;
        {
            let mut insert = tx.prepare("INSERT INTO preview_reclaim_pack VALUES(?1,?2,?3,?4,?5,?6,?7,?8)")?;
            for (id, w) in &record.packs {
                insert.execute(params![repo_id, id, w.file_id, w.len, w.head, w.counted_ms, w.waited_ms, w.runs])?;
            }
        }
        tx.execute(
            "INSERT OR REPLACE INTO preview_reclaim_repository VALUES(?1,?2,?3)",
            params![repo_id, self.session.profile.repository_id, record.head],
        )?;
        tx.commit()?;
        Ok(())
    }
    /// Records what is unused now and removes what has been unused for long
    /// enough. A pack that cannot be removed stays recorded for the next run.
    pub(super) fn reclaim(&mut self, now: u64) -> Result<Reclaimed> {
        let head = self.head.generation;
        if head == 0 {
            return Ok(Reclaimed::default());
        }
        let used = |m: &Manifest| -> BTreeSet<String> { m.entries.values().map(|e| e.pack_id.clone()).collect() };
        let mut db = self.open_record()?;
        let mut record = self.read_record(&db)?.unwrap_or(Record { head: 1, packs: BTreeMap::new() });
        // Packs the last head still listed may have been dropped since, so the
        // scan starts there and not after it.
        let mut listed = BTreeMap::new();
        for generation in record.head..=head {
            let manifest = self.manifest(generation)?;
            if generation > record.head {
                // Used again in between: the wait starts over.
                let used = used(&manifest);
                record.packs.retain(|id, _| !used.contains(id));
            }
            listed.extend(
                manifest.packs.into_iter().filter(|(_, p)| p.domain == Domain::Preview).map(|(id, p)| (id, p.len)),
            );
        }
        let current = used(&self.head);
        record.packs.retain(|id, waiting| {
            !current.contains(id) && self.repo.preview_pack_file_id(id).ok().flatten().as_ref() == Some(&waiting.file_id)
        });
        for waiting in record.packs.values_mut() {
            waiting.count(head, now);
        }
        for (id, len) in listed {
            if current.contains(&id) || record.packs.contains_key(&id) || record.packs.len() >= MAX_WAITING {
                continue;
            }
            if let Some(file_id) = self.repo.preview_pack_file_id(&id)? {
                record.packs.insert(id, Waiting::new(file_id, len, head, now));
            }
        }
        // A full list forgets where it stopped, so the next run scans again.
        record.head = if record.packs.len() < MAX_WAITING { head } else { 1 };
        self.write_record(&mut db, &record)?;

        let mut due: BTreeMap<String, Option<PackInfo>> = record
            .packs
            .iter()
            .filter(|(_, w)| w.due(head))
            .map(|(id, _)| (id.clone(), None))
            .collect();
        if due.is_empty() {
            return Ok(Reclaimed::default());
        }
        // One generation that does not load or authenticate ends this run.
        for generation in 1..=head {
            let manifest = self.manifest(generation)?;
            for entry in manifest.entries.values() {
                let recent = record.packs.get(&entry.pack_id).is_some_and(|w| generation >= w.head);
                if recent || entry.identity.domain != Domain::Preview {
                    due.remove(&entry.pack_id);
                }
            }
            for (id, pack) in manifest.packs {
                let Some(seen) = due.get_mut(&id) else { continue };
                let matches = pack.domain == Domain::Preview
                    && record.packs.get(&id).is_some_and(|w| w.len == pack.len)
                    && seen.as_ref().is_none_or(|s| *s == pack);
                if matches {
                    *seen = Some(pack);
                } else {
                    due.remove(&id);
                }
            }
        }
        due.retain(|_, pack| pack.is_some());
        if due.is_empty() {
            return Ok(Reclaimed::default());
        }
        self.boundary.checked_facts()?;
        // The head may still list an unused pack. It stops doing so first, so no
        // head ever names a pack that is gone.
        if due.keys().any(|id| self.head.packs.contains_key(id)) {
            let codec = &self.session.keys.manifest;
            self.head =
                immutable_pack::tidy_previews(self.repo, &self.head, &BTreeSet::new(), &[], Vec::new(), codec)?;
        }
        let head = self.head.generation;
        let mut done = Reclaimed::default();
        for (id, pack) in due {
            let (Some(pack), Some(waiting)) = (pack, record.packs.get(&id)) else { continue };
            if done.packs == RUN_PACKS || done.bytes + pack.len > RUN_BYTES {
                break;
            }
            let unchanged = || -> Result<()> {
                self.session.ensure_preview_gate_active()?;
                ensure!(self.repo.latest_pack()? == head, "pack head changed before removal");
                Ok(())
            };
            // In use or denied: it stays recorded and is tried again next run.
            match self.repo.remove_preview_pack(&pack, &waiting.file_id, unchanged) {
                Ok(()) => {
                    done.packs += 1;
                    done.bytes += pack.len;
                    record.packs.remove(&id);
                }
                Err(_err) => {
                    #[cfg(test)]
                    eprintln!("preview pack kept: {_err:#}");
                }
            }
        }
        if done.packs > 0 {
            self.write_record(&mut db, &record)?;
        }
        Ok(done)
    }
}
