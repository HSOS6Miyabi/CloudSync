use cloudsync_store::remote_store::OpenStore;
use super::*;
use super::backup_binding::{Binding as BackupBinding, Decision as BackupDecision, Ledger as BackupLedger, VerifiedRepository as BackupVerified};
fn freeze_backup_scope(config:&Config)->Result<Option<(Config,String)>>{
    require_restic_family(config)?;
    if !matches!(config.backend.as_str(),"webdav"|"ftps"){return Ok(None)}
    let mut scoped=config.clone();
    // Resolve only scope fields. Normal Config::open resolves actual
    // credentials and constructs the immutable verified TLS transport.
    for key in ["endpoint","root","username","user"]{
        if let Some(reference)=scoped.credentials.remove(key) {
            let resolved=std::env::var(reference).context("missing configured backup scope")?;
            scoped.options.insert(key.into(),resolved);
        }
    }
    let endpoint=scoped.options.get("endpoint").context("missing backup endpoint")?;
    let scheme=reqwest::Url::parse(endpoint)?.scheme().to_owned();
    if scoped.backend=="webdav"&&scheme=="http"{return Ok(None)}
    ensure!((scoped.backend=="webdav"&&scheme=="https")||(scoped.backend=="ftps"&&scheme=="ftps"),"invalid TLS backup endpoint");
    // No stable principal for bearer token is available; reject unknown
    // principal rather than silently assume it is the same account.
    if scoped.backend=="webdav"{
        ensure!(!scoped.credentials.contains_key("token")&&!scoped.options.get("token").is_some_and(|s|!s.is_empty()),"backup TLS profile binding requires a named WebDAV account");
    }
    let name=if scoped.backend=="webdav"{"username"}else{"user"};
    let account=scoped.options.get(name).filter(|s|!s.is_empty()).context("backup TLS profile binding requires a named account")?;
    let root=scoped.options.get("root").map(String::as_str).unwrap_or("/");
    let digest=model::digest(&serde_json::to_vec(&("backup-destination-scope-v1",&scoped.backend,endpoint,root,account))?);
    Ok(Some((scoped,digest)))
}
fn authenticated_repository_info(config:&Config,store:&Store,password:&str)->Result<NativeRepositoryInfo>{
    require_restic_password(config,password)?;
    // Normal authenticated exact repository identity from the same verified
    // Store; no local cache, lock file or remote snapshot write.
    let backends=RepositoryBackends::new(Arc::new(backend(config,store.clone())?),None);
    let mut opts=RepositoryOptions::default();opts.no_cache=true;
    let repo=Repository::new_for_hash_algorithm(&opts,&backends,repository_algorithm(config)?)?.open(&credentials(password)?)?;
    Ok(native_repository_info(repo.config(),repo.repository_hash_algorithm()))
}
pub(super) fn backup_identity_read(config:&Config,store:&Store,password:&str)->Result<String>{
    Ok(authenticated_repository_info(config,store,password)?.repository)
}
#[derive(Serialize)]
pub struct BackupProfileIdentity{repository:String,destination:String,trust:String,version:u32,compression:Option<i32>,repository_format:cloudsync_store::remote_store::ResticRepositoryFormat}
pub fn backup_profile_inspect(config:&Config,password:&str)->Result<BackupProfileIdentity>{
    require_restic_password(config,password)?;
    let (scoped,destination)=freeze_backup_scope(config)?.context("TLS backup binding supports HTTPS WebDAV and FTPS only")?;
    let store=scoped.open()?;
    let (trust,_)=store.tls_trust_binding().context("TLS backup trust unavailable")?;
    let info=authenticated_repository_info(&scoped,&store,password)?;
    Ok(BackupProfileIdentity{repository:info.repository,destination,trust:trust.into(),version:info.version,compression:info.compression,repository_format:info.repository_format})
}
/// Explicit fresh setup or revalidation. Workspace exclusive lock spans
/// pending proof and publication. Never infer ownership of a legacy index.
pub fn bind_backup_profile(root:&Path,state:&Path,config:&Config,password:&str,expected_repository:&str,revalidate:bool)->Result<BackupProfileIdentity>{
    require_restic_password(config,password)?;
    bind_backup_workspace(Workspace::open(root,state)?,None,config,password,expected_repository,revalidate)
}
pub fn bind_registered_backup_profile(route:RegisteredWorkspaceRoute,config:&Config,password:&str,expected_repository:&str,revalidate:bool)->Result<BackupProfileIdentity>{
    let (w,family)=route.open_verified(config,password)?;
    bind_backup_workspace(w,Some(family),config,password,expected_repository,revalidate)
}
fn bind_backup_workspace(w:Workspace,family:Option<cloudsync_engine::processor_family_gate::VerifiedProcessorFamily>,config:&Config,password:&str,expected_repository:&str,revalidate:bool)->Result<BackupProfileIdentity>{
    ensure!(model::valid_hash(expected_repository),"expected authenticated repository identity required");
    let (scoped,destination)=freeze_backup_scope(config)?.context("TLS backup binding supports HTTPS WebDAV and FTPS only")?;
    w.verify()?;
    let ledger=BackupLedger::open(&w.state)?;
    let fresh_seal=if !revalidate{
        if let Some(family)=family.as_ref(){Some(ledger.registered_fresh_seal(&w,family,config)?)}
        else{ledger.require_fresh_state()?;None}
    }else{
        let old=ledger.current()?.context("legacy backup trust is unbound; create a new profile without migrating old state")?;
        old.verify_destination(&destination)?;old.verify_repository(expected_repository)?;None
    };
    let store=scoped.open()?;store.check_disjoint(&w.root,&w.state)?;
    let (trust,_)=store.tls_trust_binding().context("TLS backup trust unavailable")?;
    let info=if revalidate{
        let pending=ledger.begin_explicit_rotation(&destination,expected_repository,trust)?;
        let info=authenticated_repository_info(&scoped,&store,password)?;
        let repository=&info.repository;
        ensure!(repository.as_str()==expected_repository,"backup repository identity changed");
        let verified=BackupVerified::from_authenticated_session(&destination,repository,trust)?;
        w.verify()?;
        ledger.commit_rotation_under_workspace_lock(pending,&verified)?;info
    }else{
        let decision=if let Some(family)=family.as_ref(){
            ledger.begin_verified_registered_profile(&w,family,config,&destination,trust)?
        }else{ledger.begin_verified_new_profile(&destination,trust)?};
        let BackupDecision::Fresh(pending)=decision else{anyhow::bail!("backup state already bound")};
        let info=authenticated_repository_info(&scoped,&store,password)?;
        let repository=&info.repository;
        ensure!(repository.as_str()==expected_repository,"backup repository identity changed");
        let verified=BackupVerified::from_authenticated_session(&destination,repository,trust)?;
        w.verify()?;
        // Keep the exact pre-transport authority, no unknown neighbors or
        // additional state components. Never publish trust after a changed
        // owner/authority, even if the remote identity authenticated.
        if let Some(family)=family.as_ref(){
            ensure!(Some(ledger.registered_fresh_seal(&w,family,config)?)==fresh_seal,
                "fresh backup authority changed before trust publication");
        }else{ledger.require_fresh_state()?;}
        ledger.commit_fresh(pending,&verified)?;info
    };
    Ok(BackupProfileIdentity{repository:info.repository,destination,trust:trust.into(),version:info.version,compression:info.compression,repository_format:info.repository_format})
}
/// Existing durable backup trust is independent prior repository-ID evidence.
/// Never create it for legacy migration or infer an ID from the destination.
pub(super) fn verify_legacy_backup_binding(w:&Workspace,config:&Config,repository:&str,trust:Option<&str>)->Result<bool>{
    let ledger=BackupLedger::open(&w.state)?;
    let Some(prior)=ledger.current()? else{return Ok(false)};
    let (_,destination)=freeze_backup_scope(config)?.context("prior backup TLS scope unavailable")?;
    prior.verify_destination(&destination)?;
    let bound=ledger.check_existing(&destination,trust.context("prior backup TLS trust unavailable")?)?;
    ensure!(bound==prior,"prior backup trust binding changed");
    bound.verify_repository(repository)?;Ok(true)
}
/// Read persistent binding before remote locks; legacy TLS and downgrades
/// are rejected. All subsequent operations use this immutable Store.
pub(super) fn ready_backup_store(w:&Workspace,config:&Config)->Result<(Config,Store,Option<BackupBinding>)>{
    require_restic_family(config)?;
    let ledger=BackupLedger::open(&w.state)?;
    let prior=ledger.current()?;
    match freeze_backup_scope(config)?{
        Some((scoped,destination))=>{
            let old=prior.context("backup TLS trust is unbound; explicit setup for a new state is required")?;
            old.verify_destination(&destination)?;
            let store=scoped.open()?;
            let (trust,_)=store.tls_trust_binding().context("TLS backup trust unavailable")?;
            let bound=ledger.check_existing(&destination,trust)?;
            Ok((scoped,store,Some(bound)))
        },
        None=>{ensure!(prior.is_none(),"backup certificate trust is no longer established");Ok((config.clone(),config.open()?,None))}
    }
}
/// Existing authenticated Session must not use a different trust transport
/// for recovery or incremental writer operations.
pub(super) fn checked_session_store(config:&Config,session:&SharedSession)->Result<Store>{
    require_restic_family(config)?;
    let (destination,trust,transport_policy,algorithm)={let prior=session.lock().map_err(|_|anyhow::anyhow!("repository session unavailable"))?;
        (prior.destination.clone(),prior.store.tls_trust_binding().map(|(marker,explicit)|(marker.to_owned(),explicit)),
         prior.store.remote_http_security(),prior.repo.repository_hash_algorithm())};
    ensure!(destination==config.destination_fingerprint()?&&repository_algorithm(config)?==algorithm,"repository destination or format changed");
    let store=config.open()?;
    ensure!(trust.as_ref().map(|(marker,explicit)|(marker.as_str(),*explicit))==store.tls_trust_binding(),"repository certificate trust has changed; explicit revalidation is required");
    // A checked existing writer session is not authority to adopt different
    // TLS/redirect options (S3 has no WebDAV-style explicit CA marker).
    // Reopen/authenticate the repository using the new transport snapshot.
    ensure!(transport_policy==store.remote_http_security(),"repository connection policy changed; reopen the authenticated session");
    Ok(store)
}
#[cfg(test)]
mod tests{
    use super::*;
    fn fixture()->Config{Config{processor_family:cloudsync_base::processor_family::ProcessorFamily::Restic,restic_native_compression:None,restic_repository_format:Some(cloudsync_base::storage_config::ResticRepositoryFormat::ResticSha256),cloudsync_checksum_compatibility_seed:None,backend:"webdav".into(),options:std::collections::BTreeMap::from([
      ("endpoint".into(),"https://127.0.0.1:1/dav".into()),("root".into(),"/fixture".into()),
      ("username".into(),"fixture".into()),("password".into(),"synthetic".into()),
      ("tls_ca_file".into(),"synthetic-first-path".into())
    ]),credentials:Default::default()}}
    // The test's authenticated-repository marker is synthetic, not a real
    // TLS or remote repository. All registry, native workspace, SQLite and
    // namespace qualification is the normal product implementation.
    #[test]fn registered_fresh_backup_requires_exact_pristine_authority()->Result<()>{
        use cloudsync_engine::workspaces::Registry;
        let password="synthetic-restic-password";
        let config=fixture();
        for internal in [false,true]{
            let t=tempfile::tempdir()?;let p=t.path().canonicalize()?;
            let root=p.join("root");fs::create_dir(&root)?;
            let state=if internal{root.join(".cloudsync-work").join("index")}else{p.join("state")};
            let registry=Registry::owned_fixture(&t)?;
            let route=|cfg:&Config,enroll|RegisteredWorkspaceRoute::preflight_in(registry.clone(),"restic-fresh-bind",&root,&state,cfg,password,false,enroll);
            let(w,family)=route(&config,true)?.open_verified(&config,password)?;
            assert!(family.was_fresh_enrollment());
            let ledger=BackupLedger::open(&w.state)?;
            let initial=ledger.registered_fresh_seal(&w,&family,&config)?;
            let(_,destination)=freeze_backup_scope(&config)?.unwrap();
            let marker=format!("cs-trust-v1:{}",model::digest(b"fixture TLS trust"));
            assert!(ledger.require_fresh_state().is_err(),"legacy setup must not adopt family artifacts");
            assert!(ledger.begin_verified_new_profile(&destination,&marker).is_err());
            assert!(ledger.current()?.is_none());
            let foreign=w.state.join("unknown-neighbor");
            fs::OpenOptions::new().write(true).create_new(true).open(&foreign)?.write_all(b"retain foreign state")?;
            assert!(ledger.registered_fresh_seal(&w,&family,&config).is_err());
            assert!(ledger.begin_verified_registered_profile(&w,&family,&config,&destination,&marker).is_err());
            assert_eq!(fs::read(&foreign)?,b"retain foreign state");
            fs::remove_file(&foreign)?; // only this test's CREATE_NEW file
            assert!(ledger.registered_fresh_seal(&w,&family,&config)?==initial);
            let db=w.state.join("state.db");
            {
                let c=rusqlite::Connection::open(&db)?;
                c.execute_batch("CREATE TABLE unknown_owned_fixture(value TEXT NOT NULL); INSERT INTO unknown_owned_fixture VALUES('retain');")?;
            }
            assert!(ledger.registered_fresh_seal(&w,&family,&config).is_err(),"unregistered schema objects are not fresh");
            {
                let c=rusqlite::Connection::open(&db)?;
                let retained:String=c.query_row("SELECT value FROM unknown_owned_fixture",[],|r|r.get(0))?;
                assert_eq!(retained,"retain");
                c.execute_batch("DROP TABLE unknown_owned_fixture;")?; // only this test's own table
            }
            assert!(ledger.registered_fresh_seal(&w,&family,&config)?==initial);
            let mut changed=config.clone();changed.options.insert("root".into(),"/different-fixture".into());
            assert!(ledger.registered_fresh_seal(&w,&family,&changed).is_err());
            let other=p.join("foreign-state");fs::create_dir(&other)?;
            assert!(BackupLedger::open(&other)?.registered_fresh_seal(&w,&family,&config).is_err());
            let BackupDecision::Fresh(pending)=ledger.begin_verified_registered_profile(&w,&family,&config,&destination,&marker)? else{panic!("fresh pending required")};
            assert!(ledger.current()?.is_none());
            drop(pending); // local admission test; do not manufacture a real authenticated session
            drop(family);drop(w);
            let(w,existing)=route(&config,false)?.open_verified(&config,password)?;
            assert!(!existing.was_fresh_enrollment());
            assert!(ledger.registered_fresh_seal(&w,&existing,&config).is_err());
            assert!(ledger.begin_verified_registered_profile(&w,&existing,&config,&destination,&marker).is_err());
            assert!(ledger.current()?.is_none());
        }
        Ok(())
    }
    #[test]fn registered_fresh_backup_reaches_real_transport_setup_but_never_binds_without_authentication()->Result<()>{
        use cloudsync_engine::workspaces::Registry;
        let t=tempfile::tempdir()?;let p=t.path().canonicalize()?;
        let root=p.join("root");let state=p.join("state");fs::create_dir(&root)?;
        let user_file=root.join("payload.bin");fs::write(&user_file,b"owner fixture payload")?;
        let registry=Registry::owned_fixture(&t)?;
        let mut config=fixture();
        // Intentional absent fixture CA: the legitimate transport opener must
        // be reached, but it fails BEFORE any socket or repository operation.
        config.options.insert("tls_ca_file".into(),p.join("nonexistent-fixture-ca.pem").to_string_lossy().into_owned());
        let password="synthetic-restic-password";
        let route=RegisteredWorkspaceRoute::preflight_in(registry.clone(),"restic-transport-fixture",&root,&state,&config,password,false,true)?;
        let expected=model::digest(b"synthetic expected repository, not an authenticated ID");
        let error=bind_registered_backup_profile(route,&config,password,&expected,false).err().context("missing CA unexpectedly established trust")?;
        let text=format!("{error:#}");
        ensure!(text.contains("read CA certificate metadata"),"did not reach real TLS CA setup: {text}");
        assert!(BackupLedger::open(&state)?.current()?.is_none());
        assert_eq!(fs::read(user_file)?,b"owner fixture payload");
        let route=RegisteredWorkspaceRoute::preflight_in(registry,"restic-transport-fixture",&root,&state,&config,password,false,false)?;
        let error=bind_registered_backup_profile(route,&config,password,&expected,false).err().context("existing unbound owner became fresh")?;
        ensure!(format!("{error:#}").contains("not a fresh enrollment receipt"),"existing-state denial must precede CA setup: {error:#}");
        assert!(BackupLedger::open(&state)?.current()?.is_none());
        Ok(())
    }
    #[test]fn scope_keeps_same_account_but_rejects_unknown_and_different(){
        let a=fixture();let (_,orig)=freeze_backup_scope(&a).unwrap().unwrap();
        let mut b=a.clone();b.options.insert("tls_ca_file".into(),"synthetic-moved-path".into());b.options.insert("password".into(),"synthetic-new-password".into());
        assert_eq!(freeze_backup_scope(&b).unwrap().unwrap().1,orig);
        b.options.insert("username".into(),"other".into());assert_ne!(freeze_backup_scope(&b).unwrap().unwrap().1,orig);
        b=a.clone();b.options.insert("root".into(),"/different".into());assert_ne!(freeze_backup_scope(&b).unwrap().unwrap().1,orig);
        b=a.clone();b.options.insert("endpoint".into(),"https://127.0.0.1:2/dav".into());assert_ne!(freeze_backup_scope(&b).unwrap().unwrap().1,orig);
        b=a.clone();b.options.insert("token".into(),"synthetic".into());assert!(freeze_backup_scope(&b).is_err());
        b=a.clone();b.options.remove("username");assert!(freeze_backup_scope(&b).is_err());
        b=a.clone();b.options.insert("endpoint".into(),"http://127.0.0.1:1/dav".into());assert!(freeze_backup_scope(&b).unwrap().is_none());
        b.backend="local".into();assert!(freeze_backup_scope(&b).unwrap().is_none());
    }
}