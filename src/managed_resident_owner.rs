//! In-process boundary for a trusted package and repository authority.
//! Neither the CLI parser nor repository data can supply an implementation.
use crate::immutable_pack::ObservedPreviewAuthority;
use crate::local_managed_repository::{ManagedNativePreviewWorkerGrant, ManagedPreviewWitness};
use crate::preview_pack::{
    NativeWorkerInstallReference, OwnerNativeWorkerInstall, TrustedNativeWorkerProvision,
};
use anyhow::{ensure, Context, Result};

#[derive(Clone, PartialEq, Eq)]
pub struct ItemRequest {
    pub session: String,
    pub epoch: String,
    pub repository: String,
    pub workspace_identity: String,
    pub catalog_generation: u64,
    pub key_version: u32,
    pub policy_digest: String,
    pub path: String,
    pub logical_id: String,
    pub content_version: String,
    pub directory_id: String,
    pub parent_id: String,
    pub digest: String,
    pub size: u64,
    pub publish: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ItemApproval {
    pub request: ItemRequest,
    pub shared_scope: String,
    pub generation: u64,
    pub shared_policy_digest: String,
    pub package_digest: String,
}
/// Implemented by the already authenticated product host. Re-observe the
/// independent repository policy each time, including logout/revocation.
/// A read approval must not imply permission to publish. The local package
/// owner must verify signing/import provenance, protected installation,
/// AppContainer membership, zero capabilities and no network exemptions.
pub trait ResidentPreviewHost: Send + Sync {
    fn current_approval(&self, request: &ItemRequest) -> Option<ItemApproval>;
    fn current_installation(
        &self,
        _approval: &ItemApproval,
    ) -> Option<NativeWorkerInstallReference> {
        None
    }
    fn acquire_installation(&self, _approval: &ItemApproval) -> Option<OwnerNativeWorkerInstall> {
        None
    }
}

pub(crate) struct ItemLease<'a> {
    host: &'a dyn ResidentPreviewHost,
    grant: ItemApproval,
    shared: [u8; 32],
    fence: ObservedPreviewAuthority,
    installation: std::sync::OnceLock<NativeWorkerInstallReference>,
}
impl<'a> ItemLease<'a> {
    pub(crate) fn acquire(host: &'a dyn ResidentPreviewHost, request: ItemRequest) -> Result<Self> {
        let grant = host
            .current_approval(&request)
            .context("resident item authorization absent")?;
        ensure!(
            grant.request == request,
            "resident item authorization changed"
        );
        let shared = crate::preview_pack::native_shared_publication_reference(
            &grant.shared_scope,
            grant.generation,
            &grant.shared_policy_digest,
            &grant.package_digest,
        )?;
        let lease = Self {
            host,
            grant,
            shared,
            fence: ObservedPreviewAuthority::default(),
            installation: std::sync::OnceLock::new(),
        };
        ensure!(lease.current(), "resident item authorization retired");
        Ok(lease)
    }
    pub(crate) fn current(&self) -> bool {
        self.fence
            .check(|| self.host.current_approval(&self.grant.request).as_ref() == Some(&self.grant))
    }
    pub(crate) fn witness(
        &self,
        w: &ManagedPreviewWitness,
        policy: &str,
    ) -> Option<ManagedNativePreviewWorkerGrant> {
        let r = &self.grant.request;
        let c = &w.current;
        if r.session != w.scope.owner_session
            || r.epoch != w.scope.owner_epoch
            || r.repository != w.repo_id
            || r.workspace_identity != w.scope.profile.root_identity
            || r.catalog_generation != w.catalog_generation
            || r.key_version != c.key_version
            || r.policy_digest != policy
            || r.path != c.relative_path
            || r.logical_id != c.logical_id
            || r.content_version != c.content_version
            || r.directory_id != c.directory_id
            || r.parent_id != c.parent_id
            || r.digest != c.source.hash
            || r.size != c.source.size
            || !self.current()
        {
            return None;
        }
        Some(ManagedNativePreviewWorkerGrant {
            witness: w.clone(),
            active_policy_digest: policy.into(),
            shared_publication_scope: self.grant.shared_scope.clone(),
            shared_publication_generation: self.grant.generation,
            shared_policy_digest: self.grant.shared_policy_digest.clone(),
            package_digest: self.grant.package_digest.clone(),
        })
    }
}
impl TrustedNativeWorkerProvision for ItemLease<'_> {
    fn current_native_worker_reference(&self) -> Option<NativeWorkerInstallReference> {
        if !self.grant.request.publish || !self.current() {
            return None;
        }
        let reference = self.host.current_installation(&self.grant);
        if !self.fence.check(|| {
            reference
                .as_ref()
                .and_then(|r| r.shared_publication_reference().ok())
                == Some(self.shared)
                && reference
                    .as_ref()
                    .is_some_and(|r| self.installation.get_or_init(|| r.clone()) == r)
        }) || !self.current()
        {
            return None;
        }
        reference
    }
    fn approved_native_worker(&self) -> Option<OwnerNativeWorkerInstall> {
        let before = self.current_native_worker_reference()?;
        let file = self.host.acquire_installation(&self.grant);
        if !self.fence.check(|| file.is_some()) {
            return None;
        }
        let file = file?;
        (self.current_native_worker_reference().as_ref() == Some(&before)).then_some(file)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    struct ReadOnly(AtomicBool);
    impl ResidentPreviewHost for ReadOnly {
        fn current_approval(&self, r: &ItemRequest) -> Option<ItemApproval> {
            if r.publish || !self.0.load(Ordering::SeqCst) {
                return None;
            }
            Some(ItemApproval {
                request: r.clone(),
                shared_scope: "1".repeat(64),
                generation: 3,
                shared_policy_digest: "2".repeat(64),
                package_digest: "3".repeat(64),
            })
        }
        fn current_installation(&self, _: &ItemApproval) -> Option<NativeWorkerInstallReference> {
            panic!("read approval attempted installation access")
        }
    }
    #[test]
    fn read_approval_never_installs_and_observed_logout_is_final() -> Result<()> {
        let request = ItemRequest {
            session: "a".repeat(64),
            epoch: "b".repeat(64),
            repository: "c".repeat(64),
            workspace_identity: "fixture".into(),
            catalog_generation: 7,
            key_version: 1,
            policy_digest: "d".repeat(64),
            path: "Projects/Docs/file.pdf".into(),
            logical_id: "e".repeat(64),
            content_version: "f".repeat(64),
            directory_id: "4".repeat(64),
            parent_id: "5".repeat(64),
            digest: "6".repeat(64),
            size: 128,
            publish: false,
        };
        let host = ReadOnly(AtomicBool::new(true));
        let lease = ItemLease::acquire(&host, request.clone())?;
        assert!(lease.current());
        assert!(lease.approved_native_worker().is_none());
        assert!(ItemLease::acquire(
            &host,
            ItemRequest {
                publish: true,
                ..request
            }
        )
        .is_err());
        host.0.store(false, Ordering::SeqCst);
        assert!(!lease.current());
        host.0.store(true, Ordering::SeqCst);
        assert!(!lease.current());
        Ok(())
    }
}
