//! Explicit dormant Direct pull transaction. No production provider/Windows
//! replacement capability is wired; legacy Direct still calls its original path.
//! Never map an uncertain publish to a retry, cleanup, or baseline adoption.
use cloudsync_store::direct_reverse_plan::{
    self as planner, CommonBaseline, ContentVersion, ItemScope, LocalIdentity, LocalVersion,
    Observation, Plan, PullPolicy, RemoteVersion, RemoteVersionProof,
};
use anyhow::{ensure, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Intent {
    pub baseline: CommonBaseline,
    pub local: LocalVersion,
    pub remote: RemoteVersion,
    pub stage: LocalIdentity,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PullResult {
    Legacy,
    NotPull(Plan),
    Unsupported,
    Committed(LocalVersion),
}

// This is a PRIVATE capability contract, not an arbitrary path/URL API.
// Implementations must be constructed from the same authenticated Direct owner,
// valid logical item, selection fence and writer lease. Portable/native variants
// that cannot prove all guarantees must return None, not use ordinary overwrite.
pub(crate) trait PullAuthority {
    type Held;
    type Stage: Write;
    type Published;
    // None is a hard HOLD. Held pins exact original ordinary file + ancestors,
    // prohibits write/delete/replacement and binds authority for atomic publish.
    fn hold(&mut self, local: LocalVersion, remote: RemoteVersion) -> Result<Option<Self::Held>>;
    // Create exclusively on same volume using qualified destination parent;
    // no original data mutation, no auto-delete after an uncertain publish.
    fn stage(&mut self, held: &Self::Held) -> Result<(Self::Stage, LocalIdentity)>;
    // Strong conditional GET or authenticated immutable object. Must validate
    // exact owner/item/proof and encoding, no redirects or implicit retries.
    // Return proof of response version, never infer it from mtime/size.
    fn read_version(
        &mut self,
        held: &Self::Held,
        version: RemoteVersion,
        out: &mut dyn Write,
    ) -> Result<RemoteVersion>;
    fn sync_readback(
        &mut self,
        held: &Self::Held,
        stage: &mut Self::Stage,
        intent: Intent,
    ) -> Result<ContentVersion>;
    // Recheck SAME held file identity/content, ancestor and authorized provider.
    fn current(&mut self, held: &Self::Held, intent: Intent) -> Result<bool>;
    // Native atomic conditional replacement must bind original identity at
    // mutation, not check then close then pathname rename. No available adapter
    // for this guarantee in current Direct. Return Err on uncertainty.
    fn publish(
        &mut self,
        held: &mut Self::Held,
        stage: &mut Self::Stage,
        intent: Intent,
    ) -> Result<Self::Published>;
    // Returned object/parent lease remains retained through SQLite commit.
    fn published(
        &mut self,
        held: &Self::Held,
        published: &Self::Published,
        intent: Intent,
    ) -> Result<LocalVersion>;
}

struct Bounded<'a> {
    out: &'a mut dyn Write,
    remaining: u64,
    hash: blake3::Hasher,
}
impl Write for Bounded<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() as u64 > self.remaining {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "pull body exceeds exact bound",
            ));
        }
        let n = self.out.write(buf)?;
        if n > buf.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid stage writer",
            ));
        }
        self.remaining -= n as u64;
        self.hash.update(&buf[..n]);
        Ok(n)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

// Stable framed binary values; no URLs, credentials, arbitrary paths or names.
fn identity(i: LocalIdentity, out: &mut Vec<u8>) {
    out.extend(i.volume.to_le_bytes());
    out.extend(i.file_id);
    out.extend(i.parent_chain);
}
fn proof(p: RemoteVersionProof, out: &mut Vec<u8>) {
    match p {
        RemoteVersionProof::StrongConditional { token } => {
            out.push(1);
            out.extend(token);
        }
        RemoteVersionProof::AuthenticatedImmutable { generation, object } => {
            out.push(2);
            out.extend(generation.to_le_bytes());
            out.extend(object);
        }
    }
}
fn content(c: ContentVersion, out: &mut Vec<u8>) {
    out.extend(c.bytes.to_le_bytes());
    out.extend(c.digest);
}
fn scope(s: ItemScope) -> Vec<u8> {
    let mut o = vec![1];
    o.extend(s.owner);
    o.extend(s.epoch.to_le_bytes());
    o.extend(s.item);
    o
}
fn reserved(b: CommonBaseline, l: LocalVersion, r: RemoteVersion) -> Vec<u8> {
    let mut o = scope(b.scope);
    identity(b.local, &mut o);
    proof(b.remote, &mut o);
    content(b.content, &mut o);
    identity(l.identity, &mut o);
    content(l.content, &mut o);
    proof(r.proof, &mut o);
    content(r.content, &mut o);
    o
}
fn encoded(i: Intent) -> Vec<u8> {
    let mut o = reserved(i.baseline, i.local, i.remote);
    identity(i.stage, &mut o);
    o
}
const PULL_DDL:&str="CREATE TABLE direct_pull_intent_v1(scope BLOB PRIMARY KEY NOT NULL, intent BLOB NOT NULL, phase INTEGER NOT NULL CHECK(phase IN(0,1,2))) WITHOUT ROWID";
pub(crate) struct PullJournal<'a> {
    db: &'a mut Connection,
}
impl<'a> PullJournal<'a> {
    // Only from explicit opt-in, owner-verified existing index DB; never from
    // generic paths. Existing legacy/direct schema remains unchanged.
    pub(crate) fn open(db: &'a mut Connection) -> Result<Self> {
        let sync: i64 = db.query_row("PRAGMA synchronous", [], |r| r.get(0))?;
        ensure!(sync >= 2, "Direct pull requires FULL durability");
        let mode: String = db.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        ensure!(
            mode.eq_ignore_ascii_case("wal") || (cfg!(test) && mode.eq_ignore_ascii_case("memory")),
            "Direct pull requires WAL durability"
        );
        let t = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<String> = t
            .query_row(
                "SELECT sql FROM sqlite_schema WHERE type='table' AND name='direct_pull_intent_v1'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(ddl) = existing {
            ensure!(ddl == PULL_DDL, "Direct pull journal schema changed");
        } else {
            t.execute_batch(PULL_DDL)?;
        }
        t.commit()?;
        Ok(Self { db })
    }
    fn pending(&self, s: ItemScope) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.direct_pull_intent_v1 WHERE scope=?1)",
            params![scope(s)],
            |r| r.get(0),
        )?)
    }
    pub(crate) fn pending_any(&self) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM main.direct_pull_intent_v1)",
            [],
            |r| r.get(0),
        )?)
    }
    fn reserve(&mut self, b: CommonBaseline, l: LocalVersion, r: RemoteVersion) -> Result<()> {
        let t = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(t.execute("INSERT INTO main.direct_pull_intent_v1 SELECT ?1,?2,0 WHERE NOT EXISTS(SELECT 1 FROM main.direct_pull_intent_v1)",params![scope(b.scope),reserved(b,l,r)])?==1,"pull durable reservation");
        t.commit()?;
        Ok(())
    }
    fn bind_stage(&mut self, i: Intent) -> Result<()> {
        let t = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(t.execute("UPDATE main.direct_pull_intent_v1 SET phase=1,intent=?1 WHERE scope=?2 AND intent=?3 AND phase=0",params![encoded(i),scope(i.baseline.scope),reserved(i.baseline,i.local,i.remote)])?==1,"pull exact stage bind");
        t.commit()?;
        Ok(())
    }
    // Durable uncertainty boundary written BEFORE native publish. Restart or
    // error leaves phase2; no automatic rollback or replay.
    fn publishing(&mut self, i: Intent) -> Result<()> {
        let t = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(t.execute("UPDATE main.direct_pull_intent_v1 SET phase=2 WHERE scope=?1 AND intent=?2 AND phase=1",params![scope(i.baseline.scope),encoded(i)])?==1,"pull journal phase");
        t.commit()?;
        Ok(())
    }
    fn commit(
        &mut self,
        i: Intent,
        actual: LocalVersion,
        adopt: impl FnOnce(&rusqlite::Transaction<'_>, Intent, LocalVersion) -> Result<()>,
    ) -> Result<()> {
        let t = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            t.execute(
                "DELETE FROM main.direct_pull_intent_v1 WHERE scope=?1 AND intent=?2 AND phase=2",
                params![scope(i.baseline.scope), encoded(i)]
            )? == 1,
            "pull journal exact commit"
        );
        // Caller must perform old-baseline CAS + new local/remote and dirty
        // shard update in this SAME transaction, else return Err. No path reopen.
        adopt(&t, i, actual)?;
        t.commit()?;
        Ok(())
    }
}

pub(crate) fn run_pull<A: PullAuthority>(
    policy: PullPolicy,
    baseline: Option<CommonBaseline>,
    local: Observation<LocalVersion>,
    remote: Observation<RemoteVersion>,
    authority: &mut A,
    journal: Option<&mut PullJournal<'_>>,
    max_bytes: u64,
    adopt: impl FnOnce(&rusqlite::Transaction<'_>, Intent, LocalVersion) -> Result<()>,
) -> Result<PullResult> {
    let decision = planner::plan(policy, baseline, local, remote);
    if decision == Plan::LegacyUnchanged {
        return Ok(PullResult::Legacy);
    }
    let journal =
        journal.ok_or_else(|| anyhow::anyhow!("explicit Direct pull requires durable journal"))?;
    // Caller also must gate the whole sync pass on unresolved journal rows
    // before legacy apply/import paths, including when profile policy changes.
    ensure!(
        !journal.pending_any()?,
        "unresolved Direct pull journal; no replay or upload"
    );
    let Plan::DownloadCandidate {
        baseline,
        local,
        remote,
    } = decision
    else {
        return Ok(PullResult::NotPull(decision));
    };
    ensure!(
        remote.content.bytes <= max_bytes,
        "Direct pull exceeds configured bound"
    );
    let Some(mut held) = authority.hold(local, remote)? else {
        return Ok(PullResult::Unsupported);
    };
    // Reserve BEFORE creating any stage. Failure/crash in stage creation
    // leaves phase0; no new operation or guessed cleanup after restart.
    journal.reserve(baseline, local, remote)?;
    let (mut stage, stage_id) = authority.stage(&held)?;
    ensure!(
        stage_id.volume == local.identity.volume
            && stage_id.file_id != local.identity.file_id
            && stage_id.file_id != [0; 16]
            && stage_id.parent_chain == local.identity.parent_chain,
        "stage identity or volume mismatch"
    );
    let intent = Intent {
        baseline,
        local,
        remote,
        stage: stage_id,
    };
    journal.bind_stage(intent)?;
    // All errors from here retain durable intent + owned stage (when present).
    let mut stream = Bounded {
        out: &mut stage,
        remaining: remote.content.bytes,
        hash: blake3::Hasher::new(),
    };
    ensure!(
        authority.read_version(&held, remote, &mut stream)? == remote,
        "remote conditional version changed"
    );
    stream.flush()?;
    ensure!(
        stream.remaining == 0 && *stream.hash.finalize().as_bytes() == remote.content.digest,
        "remote body length/digest mismatch"
    );
    drop(stream);
    ensure!(
        authority.sync_readback(&held, &mut stage, intent)? == remote.content,
        "stage durable readback mismatch"
    );
    ensure!(
        authority.current(&held, intent)?,
        "owner/version/local changed before publication"
    );
    journal.publishing(intent)?;
    let published = authority.publish(&mut held, &mut stage, intent)?;
    let actual = authority.published(&held, &published, intent)?;
    ensure!(
        actual.scope == baseline.scope
            && actual.identity == stage_id
            && actual.content == remote.content,
        "published identity mismatch"
    );
    journal.commit(intent, actual, adopt)?;
    drop(published);
    drop(held);
    Ok(PullResult::Committed(actual))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn cv(b: &[u8]) -> ContentVersion {
        ContentVersion {
            bytes: b.len() as u64,
            digest: *blake3::hash(b).as_bytes(),
        }
    }
    fn facts() -> (CommonBaseline, LocalVersion, RemoteVersion, LocalIdentity) {
        let scope = ItemScope {
            owner: [1; 32],
            epoch: 2,
            item: [3; 32],
        };
        let i = LocalIdentity {
            volume: 4,
            file_id: [5; 16],
            parent_chain: [6; 32],
        };
        let b = CommonBaseline {
            scope,
            local: i,
            remote: RemoteVersionProof::StrongConditional { token: [7; 32] },
            content: cv(b"old"),
        };
        (
            b,
            LocalVersion {
                scope,
                identity: i,
                content: b.content,
            },
            RemoteVersion {
                scope,
                proof: RemoteVersionProof::StrongConditional { token: [8; 32] },
                content: cv(b"new"),
            },
            LocalIdentity {
                file_id: [9; 16],
                ..i
            },
        )
    }
    struct Fake {
        bytes: Vec<u8>,
        id: LocalIdentity,
        cap: bool,
        still: bool,
        publish_ok: bool,
        calls: Vec<&'static str>,
    }
    impl PullAuthority for Fake {
        type Held = ();
        type Stage = Vec<u8>;
        type Published = ();
        fn hold(&mut self, _: LocalVersion, _: RemoteVersion) -> Result<Option<()>> {
            self.calls.push("hold");
            Ok(self.cap.then_some(()))
        }
        fn stage(&mut self, _: &()) -> Result<(Vec<u8>, LocalIdentity)> {
            self.calls.push("stage");
            Ok((Vec::new(), self.id))
        }
        fn read_version(
            &mut self,
            _: &(),
            v: RemoteVersion,
            out: &mut dyn Write,
        ) -> Result<RemoteVersion> {
            self.calls.push("read");
            out.write_all(&self.bytes)?;
            Ok(v)
        }
        fn sync_readback(&mut self, _: &(), s: &mut Vec<u8>, _: Intent) -> Result<ContentVersion> {
            self.calls.push("sync");
            Ok(cv(s))
        }
        fn current(&mut self, _: &(), _: Intent) -> Result<bool> {
            self.calls.push("current");
            Ok(self.still)
        }
        fn publish(&mut self, _: &mut (), _: &mut Vec<u8>, _: Intent) -> Result<()> {
            self.calls.push("publish");
            ensure!(self.publish_ok, "uncertain");
            Ok(())
        }
        fn published(&mut self, _: &(), _: &(), i: Intent) -> Result<LocalVersion> {
            self.calls.push("published");
            Ok(LocalVersion {
                scope: i.baseline.scope,
                identity: i.stage,
                content: i.remote.content,
            })
        }
    }
    fn fixture() -> (Connection, Fake) {
        let (_, _, _, id) = facts();
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch("PRAGMA synchronous=FULL;CREATE TABLE own_baseline(value INTEGER); INSERT INTO own_baseline VALUES(0);").unwrap();
        (
            db,
            Fake {
                bytes: b"new".to_vec(),
                id,
                cap: true,
                still: true,
                publish_ok: true,
                calls: vec![],
            },
        )
    }
    fn adopt(t: &rusqlite::Transaction<'_>, _: Intent, _: LocalVersion) -> Result<()> {
        ensure!(
            t.execute("UPDATE own_baseline SET value=1 WHERE value=0", [])? == 1,
            "baseline CAS"
        );
        Ok(())
    }
    fn run(db: &mut Connection, f: &mut Fake, policy: PullPolicy) -> Result<PullResult> {
        let (b, l, r, _) = facts();
        if policy == PullPolicy::LegacyDisabled {
            return run_pull(
                policy,
                Some(b),
                Observation::Present(l),
                Observation::Present(r),
                f,
                None,
                16,
                adopt,
            );
        }
        run_pull(
            policy,
            Some(b),
            Observation::Present(l),
            Observation::Present(r),
            f,
            Some(&mut PullJournal::open(db)?),
            16,
            adopt,
        )
    }
    #[test]
    fn gap_receipt_requires_exact_stage_and_monotone_order() -> Result<()> {
        use crate::direct_gap_publish::{Location, Object, ObjectId};
        use Phase::*;
        let (mut db, _) = fixture();
        let (baseline, local, remote, stage) = facts();
        let pull = Intent {
            baseline,
            local,
            remote,
            stage,
        };
        let object = |id: LocalIdentity, content| Object {
            id: ObjectId {
                volume: id.volume,
                file: id.file_id,
            },
            content,
        };
        let i = GapIntent {
            operation: [4; 32],
            scope: baseline.scope,
            remote,
            pull,
            original: object(local.identity, local.content),
            staged: object(stage, remote.content),
            target: Location {
                parent_chain: local.identity.parent_chain,
                name_id: [9; 32],
            },
            stage: Location {
                parent_chain: stage.parent_chain,
                name_id: [10; 32],
            },
            recovery: Location {
                parent_chain: [11; 32],
                name_id: [12; 32],
            },
        };
        let mut j = PullJournal::open(&mut db)?;
        j.reserve(baseline, local, remote)?;
        assert!(j.create_prepared(i).is_err());
        j.bind_stage(pull)?;
        j.create_prepared(i)?;
        assert!(j.cas(i, Prepared, Archived).is_err());
        assert!(j
            .cas(
                GapIntent {
                    operation: [19; 32],
                    ..i
                },
                Prepared,
                ArchiveMayHaveMoved
            )
            .is_err());
        j.cas(i, Prepared, ArchiveMayHaveMoved)?;
        drop(j);
        let mut j = PullJournal::open(&mut db)?;
        assert!(j.create_prepared(i).is_err());
        assert!(j.cas(i, Prepared, ArchiveMayHaveMoved).is_err());
        j.cas(i, ArchiveMayHaveMoved, Archived)?;
        j.cas(i, Archived, PublishMayHaveMoved)?;
        j.cas(i, PublishMayHaveMoved, Published)?;
        assert!(j.cas(i, Published, Committed).is_err());
        assert!(j.commit(pull, local, adopt).is_err());
        assert!(j.pending_any()?);
        Ok(())
    }
    #[test]
    fn exact_pull_commits_once_with_journal() {
        let (mut db, mut f) = fixture();
        assert!(matches!(
            run(&mut db, &mut f, PullPolicy::ExplicitEnabled).unwrap(),
            PullResult::Committed(_)
        ));
        assert_eq!(
            f.calls,
            [
                "hold",
                "stage",
                "read",
                "sync",
                "current",
                "publish",
                "published"
            ]
        );
        let n: i64 = db
            .query_row("SELECT count(*) FROM main.direct_pull_intent_v1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(n, 0);
        let applied: i64 = db
            .query_row("SELECT value FROM own_baseline", [], |r| r.get(0))
            .unwrap();
        assert_eq!(applied, 1);
    }
    #[test]
    fn unsupported_and_legacy_do_not_stage() {
        let (mut db, mut f) = fixture();
        f.cap = false;
        assert_eq!(
            run(&mut db, &mut f, PullPolicy::LegacyDisabled).unwrap(),
            PullResult::Legacy
        );
        assert!(f.calls.is_empty());
        let exists: i64 = db
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='direct_pull_intent_v1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(exists, 0);
        assert_eq!(
            run(&mut db, &mut f, PullPolicy::ExplicitEnabled).unwrap(),
            PullResult::Unsupported
        );
        assert_eq!(f.calls, ["hold"]);
    }
    #[test]
    fn wrong_short_long_digest_and_replaced_target_hold() {
        for body in [b"no".as_slice(), b"long", b"bad"] {
            let (mut db, mut f) = fixture();
            f.bytes = body.to_vec();
            assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
            assert!(!f.calls.contains(&"publish"));
            assert!(PullJournal::open(&mut db)
                .unwrap()
                .pending(facts().0.scope)
                .unwrap());
        }
        let (mut db, mut f) = fixture();
        f.still = false;
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        assert!(!f.calls.contains(&"publish"));
    }
    #[test]
    fn uncertain_publish_never_retries_or_advances() {
        let (mut db, mut f) = fixture();
        f.publish_ok = false;
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        let phase: i64 = db
            .query_row("SELECT phase FROM main.direct_pull_intent_v1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(phase, 2);
        let n = f.calls.len();
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        assert_eq!(n, f.calls.len());
        let v: i64 = db
            .query_row("SELECT value FROM own_baseline", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 0);
    }
    #[test]
    fn wrong_stage_volume_leaves_durable_reservation() {
        let (mut db, mut f) = fixture();
        f.id.volume = 99;
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        let phase: i64 = db
            .query_row("SELECT phase FROM main.direct_pull_intent_v1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(phase, 0);
        assert!(!f.calls.contains(&"read"));
        let n = f.calls.len();
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        assert_eq!(n, f.calls.len());
    }
    #[test]
    fn baseline_commit_failure_preserves_uncertain_intent() {
        let (mut db, mut f) = fixture();
        db.execute("UPDATE own_baseline SET value=2", []).unwrap();
        assert!(run(&mut db, &mut f, PullPolicy::ExplicitEnabled).is_err());
        let phase: i64 = db
            .query_row("SELECT phase FROM main.direct_pull_intent_v1", [], |r| {
                r.get(0)
            })
            .unwrap();
        assert_eq!(phase, 2);
        let n = f.calls.len();
        let (b, mut l, r, _) = facts();
        l.content = cv(b"edit");
        assert!(run_pull(
            PullPolicy::ExplicitEnabled,
            Some(b),
            Observation::Present(l),
            Observation::Present(r),
            &mut f,
            Some(&mut PullJournal::open(&mut db).unwrap()),
            16,
            adopt
        )
        .is_err());
        assert_eq!(n, f.calls.len());
    }
    #[test]
    fn conflicting_content_never_calls_authority() {
        let (mut db, mut f) = fixture();
        let (b, mut l, r, _) = facts();
        l.content = cv(b"edit");
        let result = run_pull(
            PullPolicy::ExplicitEnabled,
            Some(b),
            Observation::Present(l),
            Observation::Present(r),
            &mut f,
            Some(&mut PullJournal::open(&mut db).unwrap()),
            16,
            adopt,
        )
        .unwrap();
        assert!(matches!(
            result,
            PullResult::NotPull(Plan::ConflictPreserveBoth { .. })
        ));
        assert!(f.calls.is_empty());
    }
}

// A gap publication is not an implementation of PullAuthority::publish.
// Bind the exact stage reservation to a distinct phase-2 payload, so even
// the atomic publisher's ordinary commit cannot consume this receipt.
use crate::direct_gap_publish::{GapIntent, GapJournal, Phase};

fn gap_record(i: GapIntent, phase: Phase) -> Vec<u8> {
    // GapIntent::valid binds scope, original, staged and remote to pull.
    let mut record = encoded(i.pull);
    record.extend_from_slice(b"gap-v1");
    record.extend(i.operation);
    for location in [i.target, i.stage, i.recovery] {
        record.extend(location.parent_chain);
        record.extend(location.name_id);
    }
    record.push(match phase {
        Phase::Prepared => 0,
        Phase::ArchiveMayHaveMoved => 1,
        Phase::Archived => 2,
        Phase::PublishMayHaveMoved => 3,
        Phase::Published => 4,
        Phase::Committed => 5,
    });
    record
}

impl GapJournal for PullJournal<'_> {
    fn create_prepared(&mut self, i: GapIntent) -> Result<()> {
        ensure!(i.valid(), "invalid Direct gap reservation");
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute(
                "UPDATE main.direct_pull_intent_v1 SET phase=2,intent=?1
             WHERE scope=?2 AND phase=1 AND intent=?3
             AND (SELECT count(*) FROM main.direct_pull_intent_v1)=1",
                params![
                    gap_record(i, Phase::Prepared),
                    scope(i.scope),
                    encoded(i.pull)
                ]
            )? == 1,
            "missing or ambiguous Direct gap stage"
        );
        tx.commit()?;
        Ok(())
    }

    fn cas(&mut self, i: GapIntent, old: Phase, new: Phase) -> Result<()> {
        use Phase::*;
        // Committed requires baseline CAS inside the same transaction. No
        // standalone transition, recovery replay or receipt deletion here.
        ensure!(
            i.valid()
                && matches!(
                    (old, new),
                    (Prepared, ArchiveMayHaveMoved)
                        | (ArchiveMayHaveMoved, Archived)
                        | (Archived, PublishMayHaveMoved)
                        | (PublishMayHaveMoved, Published)
                ),
            "invalid Direct gap transition"
        );
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure!(
            tx.execute(
                "UPDATE main.direct_pull_intent_v1 SET intent=?1
             WHERE scope=?2 AND phase=2 AND intent=?3
             AND (SELECT count(*) FROM main.direct_pull_intent_v1)=1",
                params![gap_record(i, new), scope(i.scope), gap_record(i, old)]
            )? == 1,
            "Direct gap receipt changed"
        );
        tx.commit()?;
        Ok(())
    }
}
