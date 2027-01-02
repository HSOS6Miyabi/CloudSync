//! Checks the encryption key of a Direct workspace before anything is
//! uploaded, deleted or downloaded. A second key in one workspace leaves files
//! that neither key can read alone.
use super::*;
use crate::storage_transforms::WorkspaceTransforms;
use crate::workspace_policy_state::open_owned_workspace_state;
use wps365_sdk::transform::{CRYPT_BLOCK_SIZE,CRYPT_HEADER_SIZE};

const MODULE:&str="content_key";
const VERSION:i64=1;
const SHOWN_FILES:usize=10;
const LEDGERS:[&str;2]=["direct_oneway_transform_v1","direct_bidirectional_transform_v1"];

#[derive(Clone,Copy,Debug,Default,PartialEq,Eq)]
pub(super) enum KeyGate{
    #[default]Unchecked,
    /// The user continues with the configured key although stored files use another.
    Accept,
    Checked,
}

#[derive(Debug,PartialEq,Eq)]
struct KeyRecord{identity:Option<String>,encrypts:bool}

fn read_record(w:&Workspace)->Result<Option<KeyRecord>>{
    let Some(db)=open_owned_workspace_state(w,false)? else{return Ok(None)};
    let version:Option<i64>=db.query_row("SELECT version FROM schema_versions WHERE module=?1",[MODULE],|r|r.get(0)).optional()?;
    let Some(version)=version else{return Ok(None)};
    ensure!(version==VERSION,"Direct encryption key record has an unsupported version");
    Ok(db.query_row("SELECT identity,encrypts FROM content_key WHERE id=1",[],
        |r|Ok(KeyRecord{identity:r.get(0)?,encrypts:r.get(1)?})).optional()?)
}
fn write_record(w:&Workspace,record:&KeyRecord)->Result<()>{
    let mut db=open_owned_workspace_state(w,true)?.context("workspace state unavailable")?;
    cloudsync_workspace_state::ensure_schema(&mut db,MODULE,VERSION,|tx|{
        tx.execute_batch("CREATE TABLE content_key(id INTEGER PRIMARY KEY CHECK(id=1),identity TEXT,encrypts INTEGER NOT NULL)")?;
        Ok(())
    })?;
    db.execute("INSERT INTO content_key VALUES(1,?1,?2) ON CONFLICT(id) DO UPDATE SET identity=excluded.identity,encrypts=excluded.encrypts",
        params![record.identity,record.encrypts])?;
    Ok(())
}

/// Query for the files stored encrypted. The two-way ledger exists only after
/// the first two-way start.
fn encrypted_rows(db:&Connection)->Result<String>{
    let mut parts=Vec::new();
    for ledger in LEDGERS{
        if db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?1)",[ledger],|r|r.get(0))?{
            parts.push(format!("SELECT path FROM {ledger} WHERE codec LIKE '%crypt%'"));
        }
    }
    ensure!(!parts.is_empty(),"Direct transform ledger missing");
    Ok(parts.join(" UNION "))
}
fn paths(db:&Connection,sql:&str)->Result<Vec<String>>{
    Ok(db.prepare(sql)?.query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?)
}
fn shown(files:&[String])->String{
    let mut text=files.iter().take(SHOWN_FILES).map(|p|format!("{p:?}")).collect::<Vec<_>>().join(", ");
    if files.len()>SHOWN_FILES{text.push_str(&format!(" and {} more",files.len()-SHOWN_FILES));}
    text
}
pub(super) fn is_mismatch(error:&anyhow::Error)->bool{
    matches!(error.downcast_ref::<StartupIssue>(),Some(StartupIssue::EncryptionKeyMismatch))
}
fn refused(detail:String)->anyhow::Error{
    anyhow::anyhow!("{detail} Nothing was uploaded, downloaded or deleted.").context(StartupIssue::EncryptionKeyMismatch)
}

#[derive(Default)]
struct Proof{fits:usize,other:Vec<String>,unreadable:usize}

impl Direct{
    /// Keep the configured key even when stored files need another one. The
    /// next check lists those files and records the key.
    pub fn accept_encryption_key(&mut self){self.key_gate=KeyGate::Accept;}

    /// Opening the workspace already attached the Pack/Split route. It stores
    /// nothing with this key, but has a master key of its own.
    pub(super) fn encryption_key_admitted(&self)->bool{
        self.key_gate==KeyGate::Checked||self.s3_processor_route.is_some()
    }
    pub(super) fn check_encryption_key(&mut self)->Result<()>{
        if self.encryption_key_admitted(){return Ok(())}
        self.admit_encryption_key(self.transforms.as_ref(),self.key_gate==KeyGate::Accept)?;
        self.key_gate=KeyGate::Checked;
        Ok(())
    }

    pub(super) fn admit_encryption_key(&self,next:Option<&WorkspaceTransforms>,accept:bool)->Result<()>{
        let identity=match next{Some(t)=>t.crypt_key_identity()?.map(|k|k.to_hex().to_string()),None=>None};
        let encrypts=next.is_some_and(|t|t.policy().base().encrypt||t.policy().rules().iter().any(|r|r.patch.encrypt==Some(true)));
        let db=&self.db.db;
        let rows=encrypted_rows(db)?;
        let stored_encrypted=||db.query_row(&format!("SELECT EXISTS({rows})"),[],|r|r.get::<_,bool>(0));
        if identity.is_none()&&!stored_encrypted()?{return Ok(())}

        let recorded=read_record(&self.w)?;
        let record=KeyRecord{identity,encrypts};
        if let Some(old)=recorded.as_ref().filter(|old|old.identity==record.identity){
            if old.encrypts&&!encrypts{
                eprintln!("Direct encryption is switched off: new and changed files are stored unencrypted from now on.");
            }
            return if *old==record{Ok(())}else{write_record(&self.w,&record)};
        }
        let total:usize=db.query_row(&format!("SELECT COUNT(*) FROM ({rows})"),[],|r|r.get(0))?;
        // No stored file depends on a key, so a new or corrected one is harmless.
        if total==0{return write_record(&self.w,&record)}

        let key=next.filter(|_|record.identity.is_some());
        if accept{
            if let Some(key)=key{
                let proof=self.prove_key(key,&paths(db,&rows)?)?;
                for path in &proof.other{eprintln!("Direct encryption key does not read: {path}");}
                eprintln!("Direct encryption key accepted. Encrypted files: {total}, readable: {}, not readable with this key: {}, not checked because of read errors: {}. Save the unreadable files again to upload them with this key.",
                    proof.fits,proof.other.len(),proof.unreadable);
            }else{
                eprintln!("Direct continues without an encryption key. Files that stay encrypted in the storage: {total}.");
            }
            return write_record(&self.w,&record);
        }
        let Some(key)=key else{
            return Err(refused(format!("The storage holds {total} encrypted files of this workspace, but no encryption password is configured. Restore the original password and salt.")));
        };
        if recorded.is_some_and(|old|old.identity.is_some()){
            return Err(refused(format!("The encryption password or salt changed, but the storage holds {total} files encrypted with the original one. Restore the original password and salt, or use a new workspace for the new key.")));
        }

        // No existing durable key identity: every recorded encrypted member must
        // affirmatively authenticate. A bounded sample cannot establish a uniform
        // workspace key. This runs only on adoption, not recorded-key starts.
        let members=paths(db,&rows)?;
        ensure!(members.len()==total,"Direct encrypted membership changed during key adoption");
        let proof=self.prove_key(key,&members)?;
        if !proof.other.is_empty(){
            return Err(refused(if proof.fits==0{
                format!("The configured encryption password or salt does not read the files already stored by this workspace, for example {}. Restore the original password and salt.",shown(&proof.other))
            }else{
                format!("The configured encryption password and salt read {} of {} checked files, but not: {}. Those were stored with another key or are damaged. Restore the original password and salt if this is the wrong one. To keep it, run the same command once with --once --accept-encryption-key, which lists every affected file.",
                    proof.fits,proof.fits+proof.other.len(),shown(&proof.other))
            }));
        }
        if proof.unreadable!=0 {
            anyhow::bail!("the encryption key could not be checked because stored files could not be read; nothing was changed");
        }
        if proof.fits!=total {
            return Err(refused(format!("Only {} of {total} recorded encrypted files positively authenticate the configured key. Empty, missing or replaced files are not proof. Restore the missing evidence or use --once --accept-encryption-key to explicitly keep the configured key.",proof.fits)));
        }
        write_record(&self.w,&record)?;
        eprintln!("Direct encryption key confirmed with {} of {total} encrypted files and recorded.",proof.fits);
        Ok(())
    }

    /// Reads at most one cipher block of each file.
    fn prove_key(&self,key:&WorkspaceTransforms,files:&[String])->Result<Proof>{
        use crate::sync_autorepair::{classify_error,ErrorKind};
        const UNPROVEN:&str="the encryption key could not be checked because stored files could not be read; nothing was changed";
        let mut proof=Proof::default();
        let mut failed=None;
        for path in files{
            let checked=(||->Result<Option<bool>>{
                let remote=Self::remote_path(path);
                let Some(stat)=self.store.stat(&remote)?.filter(|s|s.file) else{return Ok(None)};
                let wire=self.store.read(&remote,0,stat.size.min((CRYPT_HEADER_SIZE+CRYPT_BLOCK_SIZE) as u64))?;
                key.opens_crypt_prefix(&wire)
            })();
            match checked{
                Ok(Some(true))=>proof.fits+=1,
                Ok(Some(false))=>proof.other.push(path.clone()),
                Ok(None)=>{}
                Err(error)=>{
                    // An offline storage fails for every file; one broken file does not.
                    if matches!(classify_error(&error),ErrorKind::NetworkOrTransport|ErrorKind::RateLimitOrService){
                        return Err(error.context(UNPROVEN));
                    }
                    proof.unreadable+=1;failed=Some(error);
                }
            }
        }
        match failed{
            Some(error) if proof.fits==0&&proof.other.is_empty()=>Err(error.context(UNPROVEN)),
            _=>Ok(proof),
        }
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::collections::BTreeMap;

    const PASSWORD:&str="owned-direct-key-fixture";
    const SALT:&str="owned-direct-salt-fixture";

    struct Fixture{_temp:tempfile::TempDir,root:std::path::PathBuf,state:std::path::PathBuf,remote:std::path::PathBuf,two_way:bool}
    impl Fixture{
        fn new(two_way:bool)->Result<Self>{
            let temp=tempfile::tempdir()?;
            let [root,state,remote]=["root","state","remote"].map(|n|temp.path().join(n));
            for dir in [&root,&remote]{fs::create_dir(dir)?;}
            Ok(Self{_temp:temp,root,state,remote,two_way})
        }
        fn config(&self,options:&[(&str,&str)])->Config{
            let mut all=BTreeMap::from([("root".to_owned(),self.remote.to_string_lossy().into_owned())]);
            all.extend(options.iter().map(|(k,v)|((*k).to_owned(),(*v).to_owned())));
            serde_json::from_value(serde_json::json!({"backend":"local","processor_family":"cloudsync","options":all})).unwrap()
        }
        fn open(&self,options:&[(&str,&str)])->Result<Direct>{
            let config=self.config(options);
            let fresh=!self.state.join("direct.db").exists();
            if self.two_way{
                let preflight=Direct::preflight_index(&self.root,&self.state,fresh)?;
                Direct::open_bidirectional(&self.root,&self.state,&config,fresh,BidirectionalOptions::default(),preflight)
            }else{Direct::open(&self.root,&self.state,&config,fresh,false,false)}
        }
        /// The same order as the command line: open, load the settings, then sync.
        fn start(&self,options:&[(&str,&str)],accept:bool)->Result<()>{
            let config=self.config(options);
            let file=self._temp.path().join("storage.json");
            fs::write(&file,serde_json::to_vec(&config)?)?;
            let mut direct=self.open(options)?;
            if accept{direct.accept_encryption_key();}
            direct.load_transforms_from_storage(&file,&config)?;
            direct.sync(true)
        }
        /// Writes as the versions without this check did.
        fn start_unchecked(&self,options:&[(&str,&str)])->Result<()>{
            let mut direct=self.open(options)?;
            direct.key_gate=KeyGate::Checked;
            direct.sync(true)
        }
        fn write(&self,name:&str,text:&str)->Result<()>{Ok(fs::write(self.root.join(name),text.repeat(200))?)}
        fn wire(&self,name:&str)->Vec<u8>{fs::read(self.remote.join("files").join(name)).unwrap()}
        fn readable(&self,name:&str,options:&[(&str,&str)])->bool{
            let key=WorkspaceTransforms::from_config(&self.config(options).options,&BTreeMap::new()).unwrap().unwrap();
            key.opens_crypt_prefix(&self.wire(name)).unwrap()==Some(true)
        }
        fn record(&self)->Result<Option<KeyRecord>>{read_record(&Workspace::open(&self.root,&self.state)?)}
        /// The state a workspace has after an upgrade: files, but no record.
        fn forget_record(&self)->Result<()>{
            let w=Workspace::open(&self.root,&self.state)?;
            if let Some(db)=open_owned_workspace_state(&w,false)?{
                db.execute_batch("DROP TABLE IF EXISTS content_key")?;
                db.execute("DELETE FROM schema_versions WHERE module=?1",[MODULE])?;
            }
            Ok(())
        }
        fn snapshot(&self)->Result<(BTreeMap<std::path::PathBuf,Vec<u8>>,Vec<String>,Option<KeyRecord>)>{
            fn walk(dir:&Path,out:&mut BTreeMap<std::path::PathBuf,Vec<u8>>)->Result<()>{
                for entry in fs::read_dir(dir)?{
                    let path=entry?.path();
                    if path.file_name().is_some_and(|n|n==model::WORK||n=="write.lock"){continue;}
                    if path.is_dir(){walk(&path,out)?}else{out.insert(path.clone(),fs::read(&path)?);}
                }
                Ok(())
            }
            let mut files=BTreeMap::new();walk(&self.root,&mut files)?;walk(&self.remote,&mut files)?;
            let db=Connection::open(self.state.join("direct.db"))?;
            let mut index=Vec::new();
            for table in paths(&db,"SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")?{
                let mut query=db.prepare(&format!("SELECT * FROM \"{table}\""))?;
                let columns=query.column_count();
                let mut rows=query.query([])?;
                while let Some(row)=rows.next()?{
                    let values=(0..columns).map(|i|row.get::<_,rusqlite::types::Value>(i)).collect::<rusqlite::Result<Vec<_>>>()?;
                    index.push(format!("{table}: {values:?}"));
                }
            }
            index.sort();drop(db);
            Ok((files,index,self.record()?))
        }
    }
    fn key<'a>(password:&'a str,salt:&'a str)->Vec<(&'a str,&'a str)>{
        vec![("transform_encrypt","true"),("transform_crypt_password",password),("transform_crypt_password2",salt)]
    }

    #[test]
    fn another_or_missing_key_is_refused_without_any_change()->Result<()>{
        let right=key(PASSWORD,SALT);
        let bad:[(&str,Vec<(&str,&str)>);4]=[
            ("wrong password",key("owned-other-password",SALT)),
            ("wrong salt",key(PASSWORD,"owned-other-salt")),
            ("missing salt",right[..2].to_vec()),
            ("encryption removed",Vec::new()),
        ];
        for two_way in [false,true]{for recorded in [false,true]{for (name,options) in &bad{
            let case=format!("{name}, two-way {two_way}, recorded {recorded}");
            let f=Fixture::new(two_way)?;
            for file in ["a.txt","b.txt"]{f.write(file,file)?;}
            f.start(&right,false)?;
            if !recorded{f.forget_record()?;}
            f.write("a.txt","changed while stopped")?;f.write("new.txt","new")?;fs::remove_file(f.root.join("b.txt"))?;
            let before=f.snapshot()?;
            let error=f.start(options,false).expect_err(&case);
            assert!(is_mismatch(&error),"{case}: {error:#}");
            // A caller that never loads the settings file is stopped as well.
            assert!(is_mismatch(&f.open(options)?.sync(true).expect_err(&case)),"{case}");
            assert!(f.snapshot()?==before,"{case}: a refused start changed something");

            f.start(&right,false).with_context(||case.clone())?;
            assert!(f.record()?.is_some_and(|r|r.identity.is_some()&&r.encrypts),"{case}");
            for file in ["a.txt","new.txt"]{assert!(f.readable(file,&right),"{case}: {file}");}
        }}}
        Ok(())
    }

    #[test]
    fn encryption_can_be_added_and_a_key_corrected_while_nothing_depends_on_it()->Result<()>{
        for two_way in [false,true]{
            let f=Fixture::new(two_way)?;
            f.write("plain.txt","plain")?;
            f.start(&[],false)?;
            assert_eq!(f.record()?,None);
            // A mistyped first password must not lock out a workspace without encrypted files.
            f.start(&key("owned-typing-mistake",SALT),false)?;
            let right=key(PASSWORD,SALT);
            f.start(&right,false)?;
            f.write("secret.txt","secret")?;
            f.start(&right,false)?;
            assert!(f.readable("secret.txt",&right));
            assert!(is_mismatch(&f.start(&key("owned-typing-mistake",SALT),false).unwrap_err()));
            // Switching off with the key kept stays possible: every file remains readable.
            let off=[("transform_encrypt","false"),("transform_crypt_password",PASSWORD),("transform_crypt_password2",SALT)];
            f.start(&off,false)?;
            assert!(f.record()?.is_some_and(|r|r.identity.is_some()&&!r.encrypts));
        }
        Ok(())
    }

    #[test]
    fn files_of_two_keys_are_named_and_need_an_explicit_choice()->Result<()>{
        for two_way in [false,true]{
            let f=Fixture::new(two_way)?;
            let right=key(PASSWORD,SALT);let wrong=key("owned-other-password",SALT);
            for file in ["a.txt","b.txt"]{f.write(file,file)?;}
            f.start_unchecked(&right)?;
            f.write("b.txt","changed under the wrong key")?;
            f.start_unchecked(&wrong)?;
            assert_eq!(f.record()?,None);
            let before=f.snapshot()?;
            let error=f.start(&right,false).unwrap_err();
            assert!(is_mismatch(&error));
            let text=format!("{error:#}");
            assert!(text.contains("\"b.txt\"")&&!text.contains("\"a.txt\""),"{text}");
            assert!(f.snapshot()?==before);
            f.start(&right,true)?;
            f.start(&right,false)?;
            assert!(f.readable("a.txt",&right)&&f.readable("b.txt",&wrong),"nothing is repaired on its own");
            assert!(is_mismatch(&f.start(&wrong,false).unwrap_err()));
        }
        Ok(())
    }

    #[test]
    fn a_key_without_proof_is_not_recorded()->Result<()>{
        let right=key(PASSWORD,SALT);
        let f=Fixture::new(false)?;
        fs::write(f.root.join("empty.txt"),b"")?;
        f.start(&right,false)?;
        assert!(f.wire("empty.txt").starts_with(wps365_sdk::transform::CRYPT_MAGIC));
        f.forget_record()?;
        let before=f.snapshot()?;
        let error=f.start(&right,false).unwrap_err();
        assert!(is_mismatch(&error)&&format!("{error:#}").contains("Only 0 of 1"));
        assert_eq!(f.record()?,None,"an empty file fits every key");
        assert!(f.snapshot()?==before,"unknown key must not authorize synchronization");
        f.start(&right,true)?;
        assert!(f.record()?.is_some(),"explicit acceptance is a separate path");

        #[cfg(unix)]{
            let f=Fixture::new(false)?;
            f.write("a.txt","a")?;f.write("b.txt","independently authenticated member")?;f.start(&right,false)?;f.forget_record()?;
            // A storage entry that cannot be read is no proof either way. The
            // workspace opens, transfers nothing, and continues by itself once
            // the file can be read again.
            let stored=f.remote.join("files/a.txt");let kept=f.remote.join("kept");
            fs::rename(&stored,&kept)?;std::os::unix::fs::symlink(&kept,&stored)?;
            f.write("new.txt","new")?;
            let config=f.config(&right);let file=f._temp.path().join("storage.json");
            let mut direct=f.open(&right)?;
            direct.load_transforms_from_storage(&file,&config)?;
            let error=direct.sync(true).unwrap_err();
            assert!(!is_mismatch(&error)&&format!("{error:#}").contains("could not be checked"),"{error:#}");
            assert!(!direct.encryption_key_admitted()&&!f.remote.join("files/new.txt").exists());
            fs::remove_file(&stored)?;fs::rename(&kept,&stored)?;
            direct.sync(true)?;
            assert!(f.remote.join("files/new.txt").exists());
            drop(direct);
            assert!(f.record()?.is_some());
        }
        Ok(())
    }

    #[test]
    fn complete_key_adoption_checks_more_than_the_old_sample_and_rejects_missing_members()->Result<()>{
        let right=key(PASSWORD,SALT);
        let wrong=key("owned-other-password",SALT);
        let f=Fixture::new(false)?;
        for i in 0..257 {f.write(&format!("member-{i:03}.txt"),"owned fixture content")?;}
        f.start_unchecked(&right)?;
        assert_eq!(f.record()?,None);
        // One actual encrypted member is changed under a second key, beyond the
        // old bounded sample's permissible census. All members must be checked.
        f.write("member-256.txt","changed under another test key")?;
        f.start_unchecked(&wrong)?;
        let before=f.snapshot()?;
        let err=f.start(&right,false).unwrap_err();
        assert!(is_mismatch(&err)&&format!("{err:#}").contains("member-256.txt"));
        assert!(f.snapshot()?==before);
        f.write("member-256.txt","new correct key content")?;
        f.start_unchecked(&right)?;
        // One missing member among otherwise positively authenticated content
        // must not silently turn the remaining set into proof of all members.
        let missing=f.remote.join("files/member-001.txt");
        let held=f.remote.join("kept-fixture-member");
        fs::rename(&missing,&held)?;
        let before=f.snapshot()?;
        let err=f.start(&right,false).unwrap_err();
        assert!(is_mismatch(&err)&&format!("{err:#}").contains("Only 256 of 257"));
        assert!(f.snapshot()?==before);
        fs::rename(&held,&missing)?;
        f.start(&right,false)?;
        assert!(f.record()?.is_some_and(|r|r.identity.is_some()));
        Ok(())
    }

    #[test]
    fn an_attached_pack_split_route_is_neither_refused_nor_recorded()->Result<()>{
        use crate::{direct_s3_processor_route::{DirectS3RouteConfig,RouteLimitsConfig},large_file_chunk_policy::LargeFileSplitPolicyV2,
            processor_policy::{Effective,Policy}};
        let f=Fixture::new(false)?;
        f.write("a.txt","a")?;
        f.start(&key(PASSWORD,SALT),false)?;
        let other=key("owned-other-password",SALT);
        let binding=crate::allow_roots::Binding::new("direct-s3","key-check","key-check").map_err(|e|anyhow::anyhow!("{e:?}"))?;
        let mut route=DirectS3RouteConfig{
            schema:1,enabled:true,binding:binding.clone(),destination_digest:"4".repeat(64),repo_id:"1".repeat(64),
            owner_incarnation:"2".repeat(64),remote_epoch:"3".repeat(64),
            expected_selection_revision:0,expected_policy_revision:1,expected_split_revision:0,
            pack_target_bytes:16*1024*1024,limits:RouteLimitsConfig::standard_large(),
            policy:Policy::new(binding.clone(),Effective::default(),vec![])?.materialize_owner_revision(1)?,
            split:LargeFileSplitPolicyV2::off(binding),key_params:None,master_key_env:None,
        };
        // The same order as the command line; only the master key is set later.
        let load=|options:&[(&str,&str)]|->Result<()>{
            let config=f.config(options);let file=f._temp.path().join("storage.json");
            fs::write(&file,serde_json::to_vec(&config)?)?;
            let mut direct=f.open(options)?;
            direct.load_transforms_from_storage(&file,&config)
        };
        for recorded in [true,false]{
            if !recorded{f.forget_record()?;}
            let before=f.record()?;
            assert_eq!(before.is_some(),recorded);
            route.enabled=true;route.save_atomic(&f.state)?;
            load(&other)?;
            assert_eq!(f.record()?,before);
            // A route that is switched off leaves ordinary Direct, which is checked.
            route.enabled=false;route.save_atomic(&f.state)?;
            assert!(is_mismatch(&load(&other).unwrap_err()));
            assert_eq!(f.record()?,before);
        }
        Ok(())
    }

    #[test]
    fn large_ledgers_require_complete_membership_not_a_sample()->Result<()>{
        let db=Connection::open_in_memory()?;
        db.execute_batch("CREATE TABLE direct_files(path TEXT PRIMARY KEY,entry TEXT);
            CREATE TABLE direct_oneway_transform_v1(path TEXT PRIMARY KEY,codec TEXT);
            WITH RECURSIVE n(i) AS (SELECT 0 UNION ALL SELECT i+1 FROM n WHERE i<9999)
            INSERT INTO direct_oneway_transform_v1 SELECT printf('%05d',i),'crypt' FROM n;
            INSERT INTO direct_files SELECT path,json_object('modified',CASE WHEN path='04999' THEN 2 ELSE 1 END) FROM direct_oneway_transform_v1;")?;
        // Every member of the original 10k ledger is required on first
        // adoption, including the old newest item and every path range.
        let members=paths(&db,&encrypted_rows(&db)?)?;
        assert_eq!(members.len(),10_000);
        let actual=members.into_iter().collect::<std::collections::BTreeSet<_>>();
        let expected=(0..10_000).map(|i|format!("{i:05}")).collect::<std::collections::BTreeSet<_>>();
        assert_eq!(actual,expected);
        Ok(())
    }
}
