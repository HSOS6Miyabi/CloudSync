//! Direct side of the shared encryption key check.
use super::*;
use cloudsync_base::storage_transforms::WorkspaceTransforms;
use cloudsync_base::content_key_check::{self as check,EncryptedFiles,KeyGate};

const LEDGERS:[&str;2]=["direct_oneway_transform_v1","direct_bidirectional_transform_v1"];

struct Stored<'a>{db:&'a Connection,store:&'a Store}
impl Stored<'_>{
    /// The two-way ledger exists only after the first two-way start.
    fn rows(&self)->Result<String>{
        let mut parts=Vec::new();
        for ledger in LEDGERS{
            if self.db.query_row("SELECT EXISTS(SELECT 1 FROM main.sqlite_master WHERE type='table' AND name=?1)",[ledger],|r|r.get(0))?{
                parts.push(format!("SELECT path FROM {ledger} WHERE codec LIKE '%crypt%'"));
            }
        }
        ensure!(!parts.is_empty(),"Direct transform ledger missing");
        Ok(parts.join(" UNION "))
    }
}
impl EncryptedFiles for Stored<'_>{
    /// A bounded sample cannot show that every file uses the same key. Only a
    /// workspace without a recorded key pays for this.
    fn every_file_must_prove(&self)->bool{true}
    fn count(&self)->Result<usize>{
        Ok(self.db.query_row(&format!("SELECT COUNT(*) FROM ({})",self.rows()?),[],|r|r.get(0))?)
    }
    fn each(&self,visit:&mut dyn FnMut(&str,i64)->Result<()>)->Result<()>{
        let mut query=self.db.prepare(&format!("SELECT e.path,CASE WHEN json_valid(f.entry) THEN json_extract(f.entry,'$.modified') END
            FROM ({}) e LEFT JOIN direct_files f ON f.path=e.path ORDER BY e.path",self.rows()?))?;
        let mut rows=query.query([])?;
        while let Some(row)=rows.next()?{visit(&row.get::<_,String>(0)?,row.get::<_,Option<i64>>(1)?.unwrap_or(0))?;}
        Ok(())
    }
    fn recorded_empty(&self,path:&str)->Result<bool>{
        Ok(self.db.query_row("SELECT CASE WHEN json_valid(entry) THEN json_extract(entry,'$.size')=0 END FROM direct_files WHERE path=?1",[path],
            |r|r.get::<_,Option<bool>>(0)).optional()?.flatten().unwrap_or(false))
    }
    fn read_start(&self,path:&str,limit:u64)->Result<Option<Vec<u8>>>{
        let remote=Direct::remote_path(path);
        let Some(stat)=self.store.stat(&remote)?.filter(|s|s.file) else{return Ok(None)};
        self.store.read(&remote,0,stat.size.min(limit)).map(Some)
    }
}

impl Direct{
    /// Keep the configured key even when stored files need another one. The
    /// next check lists those files and records the key.
    pub fn accept_encryption_key(&mut self){self.key_gate=KeyGate::Accept;}

    /// Opening the workspace already attached the Pack/Split route. It stores
    /// nothing with this key, but has a master key of its own.
    pub(super) fn encryption_key_admitted(&self)->bool{
        self.key_gate.checked()||self.s3_processor_route.is_some()
    }
    pub(super) fn check_encryption_key(&mut self)->Result<()>{
        if self.encryption_key_admitted(){return Ok(())}
        self.key_gate.check(&self.w,"Direct",&Stored{db:&self.db.db,store:&self.store},self.transforms.as_ref())
    }
    pub(super) fn admit_encryption_key(&self,next:Option<&WorkspaceTransforms>)->Result<()>{
        check::admit(&self.w,"Direct",&Stored{db:&self.db.db,store:&self.store},next,false)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use cloudsync_engine::workspace_policy_state::open_owned_workspace_state;
    use cloudsync_base::content_key_check::{is_mismatch,is_unconfirmed,read_record,KeyRecord};
    use std::collections::BTreeMap;

    const MODULE:&str="content_key";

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
            let tables:Vec<String>=db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")?
                .query_map([],|r|r.get(0))?.collect::<rusqlite::Result<_>>()?;
            for table in tables{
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
        for two_way in [false,true]{for recorded in [false,true]{
            let f=Fixture::new(two_way)?;
            for file in ["a.txt","b.txt"]{f.write(file,file)?;}
            f.start(&right,false)?;
            if !recorded{f.forget_record()?;}
            f.write("a.txt","changed while stopped")?;f.write("new.txt","new")?;fs::remove_file(f.root.join("b.txt"))?;
            let before=f.snapshot()?;
            for (name,options) in &bad{
                let case=format!("{name}, two-way {two_way}, recorded {recorded}");
                let error=f.start(options,false).expect_err(&case);
                assert!(is_mismatch(&error),"{case}: {error:#}");
                // A caller that never loads the settings file is stopped as well.
                assert!(is_mismatch(&f.open(options)?.sync(true).expect_err(&case)),"{case}");
                assert!(f.snapshot()?==before,"{case}: a refused start changed something");
            }

            let case=format!("right key, two-way {two_way}, recorded {recorded}");
            f.start(&right,false).with_context(||case.clone())?;
            assert!(f.record()?.is_some_and(|r|r.identity.is_some()&&r.encrypts),"{case}");
            for file in ["a.txt","new.txt"]{assert!(f.readable(file,&right),"{case}: {file}");}
        }}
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
    fn empty_files_need_no_proof_and_record_no_key()->Result<()>{
        let right=key(PASSWORD,SALT);
        let f=Fixture::new(false)?;
        fs::write(f.root.join("empty.txt"),b"")?;
        f.start(&right,false)?;
        assert!(f.wire("empty.txt").starts_with(wps365_sdk::transform::CRYPT_MAGIC));
        f.forget_record()?;
        let before=f.snapshot()?;
        f.start(&right,false)?;
        assert_eq!(f.record()?,None,"an empty file fits every key");
        assert!(f.snapshot()?.0==before.0);
        // Next to files with content it does not count: they alone decide.
        f.write("a.txt","a")?;f.start_unchecked(&right)?;
        let before=f.snapshot()?;
        let error=f.start(&key("owned-other-password",SALT),false).unwrap_err();
        assert!(is_mismatch(&error)&&!is_unconfirmed(&error)&&format!("{error:#}").contains("does not open 1 file "),"{error:#}");
        assert!(f.snapshot()?==before);
        // Only a header is left of a file with content: nothing confirms the key for it.
        let (stored,wire)=(f.remote.join("files/a.txt"),f.wire("a.txt"));
        fs::write(&stored,&wire[..wps365_sdk::transform::CRYPT_HEADER_SIZE])?;
        let before=f.snapshot()?;
        let error=f.start(&right,false).unwrap_err();
        let text=format!("{error:#}");
        assert!(is_unconfirmed(&error)&&text.contains("Only 0 of 1")&&text.contains("\"a.txt\"")&&!text.contains("empty.txt")&&!text.contains("does not"),"{text}");
        assert!(f.snapshot()?==before);
        fs::write(&stored,&wire)?;
        f.start(&right,false)?;
        assert!(f.record()?.is_some_and(|r|r.identity.is_some()));
        // A missing empty file is missing: whether it was empty cannot be seen any more.
        f.forget_record()?;fs::remove_file(f.remote.join("files/empty.txt"))?;
        let error=f.start(&right,false).unwrap_err();
        let text=format!("{error:#}");
        assert!(is_unconfirmed(&error)&&text.contains("1 file is missing in the storage")&&text.contains("\"empty.txt\""),"{text}");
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
        use crate::direct_s3_processor_route::{DirectS3RouteConfig,RouteLimitsConfig};
        use cloudsync_formats::large_file_chunk_policy::LargeFileSplitPolicyV2;
        use cloudsync_base::processor_policy::{Effective,Policy};
        let f=Fixture::new(false)?;
        f.write("a.txt","a")?;
        f.start(&key(PASSWORD,SALT),false)?;
        let other=key("owned-other-password",SALT);
        let binding=cloudsync_base::allow_roots::Binding::new("direct-s3","key-check","key-check").map_err(|e|anyhow::anyhow!("{e:?}"))?;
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
            INSERT INTO direct_oneway_transform_v1 SELECT printf('%05d',i),'crypt' FROM n;")?;
        // Every member of the original 10k ledger is required on first adoption.
        let temp=tempfile::tempdir()?;
        let stored=Stored{db:&db,store:&Store::Local(temp.path().to_owned())};
        assert!(stored.every_file_must_prove());
        let mut members=Vec::new();
        stored.each(&mut |path,_|{members.push(path.to_owned());Ok(())})?;
        assert!(members.into_iter().eq((0..10_000).map(|i|format!("{i:05}"))));
        Ok(())
    }
}
