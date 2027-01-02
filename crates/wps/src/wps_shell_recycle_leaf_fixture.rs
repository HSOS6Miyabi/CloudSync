// Opt-in Windows test-only fixtures. Each requires its own fresh private
// local NTFS TEMP and a separately authorized single ignored selector.
#![cfg(windows)]
#[cfg(test)]
pub(crate) mod own_recycle_fixture{
    use anyhow::{ensure,Result};
    use std::{fs,io::{Read,Write,Seek,SeekFrom},os::windows::{ffi::OsStrExt,fs::OpenOptionsExt,io::AsRawHandle}};
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandleEx,FileIdInfo,FILE_ID_INFO,
        FILE_FLAG_OPEN_REPARSE_POINT,FILE_FLAG_BACKUP_SEMANTICS,FILE_SHARE_READ,FILE_SHARE_DELETE,
        FILE_SHARE_WRITE,FILE_READ_ATTRIBUTES,FILE_LIST_DIRECTORY};
    extern "C"{
        fn cs_restore_fixture_unelevated()->u32;
        fn cs_restore_fixture_once(path:*const u16,held:*mut std::ffi::c_void,pidl:*const u8,size:u32,
            diagnostic:*mut u32,count:u32)->u32;
        fn cs_wps_shell_recycle_leaf_candidate_diagnostic_v3(path:*const u16,original:*mut std::ffi::c_void,volume:u64,
            file_id:*const u8,bytes:u64,pidl:*mut u8,pidl_capacity:u32,pidl_size:*mut u32,
            diagnostic:*mut u32,diagnostic_count:u32)->u32;
    }
    fn exact_positive_diagnostic(d:&[u32;73],len:u32)->bool{
        d[0]==3&&d[1]==27&&d[2]==1&&d[13]==0&&d[14]==0&&d[15]==0&&d[16]==1&&d[17]!=u32::MAX&&d[17]&0x80!=0&&
        d[18]==1&&d[19]==0&&d[20]==0&&d[23]==1&&d[24]==1&&d[25]==0&&matches!(d[26],0|0x00270008)&&
        d[27]==1&&d[28]==0&&d[29]==1&&d[30]==0&&d[33]==0&&d[36]==2&&d[37]==0&&d[38]==1&&
        d[39]==len&&len>2&&d[40]==0&&d[41]==1&&d[42]==len&&d[43]==0&&d[44]==1&&d[45]<=1&&
        d[46]==0&&d[47]==0&&d[48]==1&&d[49]==1&&d[50]==0&&d[51]==1&&d[52]==0&&d[53]==1&&
        d[54]==0&&d[56]!=u32::MAX&&d[56]&(0x10|0x40|0x400|0x1000|0x40000|0x400000)==0&&d[57]==1&&d[58]==1&&
        d[59]>0&&d[59]<32768&&d[60]==0&&d[61]==d[59]&&d[62]==0&&d[63]==1&&
        d[64]==0&&d[65]==1&&d[66]==0&&d[67]==1&&matches!((d[68],d[69]),(0,1)|(1,0))&&
        d[70]==0&&d[71]==0x40400000&&d[72]==1
    }
    #[test]
    fn fixture_diagnostic_exact_status_namespace_and_physical_gates(){
        let mut d=[u32::MAX;73];
        for i in [13,14,15,19,20,25,26,28,30,33,37,40,43,46,47,45,50,52,54,60,62,64,66,69,70]{d[i]=0;}
        for i in [2,16,18,23,24,27,29,38,41,44,48,49,51,53,57,58,63,65,67,68,72]{d[i]=1;}
        d[0]=3;d[1]=27;d[17]=0x280;d[36]=2;d[39]=24;d[42]=24;d[56]=32;d[59]=78;d[61]=78;d[71]=0x40400000;
        assert!(exact_positive_diagnostic(&d,24));
        d[26]=0x00270008;assert!(exact_positive_diagnostic(&d,24));
        d[26]=0x0027000a;assert!(!exact_positive_diagnostic(&d,24));
        d[26]=0;d[45]=0;assert!(exact_positive_diagnostic(&d,24));
        d[72]=0;assert!(!exact_positive_diagnostic(&d,24));
        d[72]=1;d[30]=5;assert!(!exact_positive_diagnostic(&d,24));
    }
    #[test]
    #[ignore="requires actual separately authorized private Windows recycle fixture, not normal unit tests"]
    fn native_own_leaf_recycle_item_and_held_original_exact_bytes()->Result<()>{
        exercise_owned_leaf(false,false)
    }
    #[test]
    #[ignore="requires separately authorized same-process Shell recycle and restore"]
    fn native_own_leaf_recycle_restore_exact_identity_and_bytes()->Result<()>{
        exercise_owned_leaf(true,false)
    }
    #[test]
    #[ignore="single-use, private Windows Shell recycle + restore + durable journal"]
    fn owned_journal_round_trip()->Result<()>{
        exercise_owned_leaf(true,true)
    }
    // The only constructor is below, after exclusive creation, backup, and
    // arming. No production configuration or external path can supply a leaf.
    pub(crate) struct FreshLeaf(fs::File,fs::File,std::path::PathBuf);
    impl FreshLeaf{
        pub(crate) fn into_parts(self)->(fs::File,fs::File,std::path::PathBuf){
            (self.0,self.1,self.2)
        }
    }
    fn exercise_owned_leaf(restore:bool,journal:bool)->Result<()>{
        let required=if journal{"private-own-journal-restore-v1"}else if restore{"private-own-restore-v1"}else{"private-own-leaf-v1"};
        ensure!(std::env::var("CS_WPS_RECYCLE_FIXTURE_ARM").as_deref()==Ok(required),"fixture not armed");
        if restore {
            ensure!(unsafe{cs_restore_fixture_unelevated()}==1,"restore fixture requires unelevated token");
        }
        let root=std::env::temp_dir();
        ensure!(root.is_absolute(),"owner private TEMP must be absolute");
        cloudsync_base::managed_local_security::local_ntfs(&root)?;
        cloudsync_base::managed_local_security::private_dir(&root)?;
        ensure!(fs::read_dir(&root)?.next().is_none(),"fixture TEMP must be fresh and empty");
        for path in root.ancestors(){if path.has_root(){cloudsync_base::managed_local_security::ordinary(path,true)?;}}
        // Atomically create only a fresh own directory; never use a caller path
        // as delete target. Directory retained to preserve fixture evidence.
        let own=root.join(format!("cs-recycle-leaf-{}",uuid::Uuid::new_v4().simple()));
        cloudsync_base::managed_local_security::create_private(&own)?;
        let _parent=fs::OpenOptions::new().access_mode(FILE_LIST_DIRECTORY|FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ|FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS|FILE_FLAG_OPEN_REPARSE_POINT).open(&own)?;
        let path=own.join("owned-synthetic-recycle-leaf.bin");
        let payload=format!("CloudSync synthetic recycle fixture {}",uuid::Uuid::new_v4());
        let data=payload.as_bytes();
        let mut create=fs::OpenOptions::new().create_new(true).write(true).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        create.write_all(data)?;create.sync_all()?;drop(create);
        cloudsync_base::managed_local_security::private_file(&path)?;
        let mut file=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ|FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
        let mut before:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut before as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"fixture full ID unavailable");
        let mut held=Vec::new();file.read_to_end(&mut held)?;
        ensure!(held==data,"owned synthetic source differs");
        let before_hash=blake3::hash(&held);
        // Outer owner runner must already hold the separately authorized
        // durable arm. Also retain a synthetic backup and exact fixture journal
        // before the call, so this TEMP cannot be used for a second attempt.
        // No automatic cleanup, retry, or power-loss directory-durability claim.
        let backup_path=own.join("recycle-fixture-preserved.bin");
        let mut backup=fs::OpenOptions::new().write(true).create_new(true).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&backup_path)?;
        backup.write_all(data)?;backup.sync_all()?;drop(backup);
        cloudsync_base::managed_local_security::private_file(&backup_path)?;
        let arm_path=own.join("recycle-fixture-armed.json");
        let id_hex=before.FileId.Identifier.iter().map(|b|format!("{b:02x}")).collect::<String>();
        let arm_bytes=serde_json::to_vec(&serde_json::json!({"phase":"armed-unknown","volume":before.VolumeSerialNumber,
            "file_id":id_hex,"size":data.len(),"blake3":before_hash.to_hex().as_str()}))?;
        let mut arm=fs::OpenOptions::new().write(true).create_new(true).share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&arm_path)?;
        arm.write_all(&arm_bytes)?;arm.sync_all()?;drop(arm);
        cloudsync_base::managed_local_security::private_file(&arm_path)?;
        if journal {
            let leaf=FreshLeaf(file,_parent,path.clone());
            crate::wps_local_recycle_host_adapter::owned_round_trip::exercise(leaf,data)?;
            ensure!(fs::read(&path)?==data&&fs::read(&arm_path)?==arm_bytes&&fs::read(&backup_path)?==data,
                "restored synthetic leaf, backup or evidence changed");
            return Ok(())
        }
        let wide:Vec<u16>=path.as_os_str().encode_wide().chain(Some(0)).collect();
        let mut pidl=vec![0u8;65536];let mut len=0;
        let mut diagnostic=[u32::MAX;73];
        let outcome=unsafe{cs_wps_shell_recycle_leaf_candidate_diagnostic_v3(wide.as_ptr(),file.as_raw_handle(),before.VolumeSerialNumber,
            before.FileId.Identifier.as_ptr(),data.len() as u64,pidl.as_mut_ptr(),pidl.len() as u32,&mut len,
            diagnostic.as_mut_ptr(),diagnostic.len() as u32)};
        ensure!(diagnostic[0]==3&&diagnostic[2]==outcome,"fixture diagnostic schema/disposition mismatch; no retry");
        // Fixed numeric fields only, no PIDL, path, or identity output.
        ensure!(outcome==1,"fixture Shell recycle not verified (disposition {outcome}, stage {}, hrDelete 0x{:08x}); no retry",diagnostic[1],diagnostic[26]);
        ensure!(len>0&&(len as usize)<=pidl.len()&&exact_positive_diagnostic(&diagnostic,len),
            "fixture actual recycled Shell item evidence incomplete; no retry");
        ensure!(fs::symlink_metadata(&path).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound),"fixture old path not absent");
        let mut after:FILE_ID_INFO=unsafe{std::mem::zeroed()};
        ensure!(unsafe{GetFileInformationByHandleEx(file.as_raw_handle() as _,FileIdInfo,(&mut after as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,"fixture held ID lost");
        ensure!(before.VolumeSerialNumber==after.VolumeSerialNumber&&before.FileId.Identifier==after.FileId.Identifier,"fixture original file identity changed");
        file.seek(SeekFrom::Start(0))?;held.clear();file.read_to_end(&mut held)?;
        ensure!(held==data&&blake3::hash(&held)==before_hash,"fixture held bytes changed");
        ensure!(fs::read(&arm_path)?==arm_bytes,"fixture armed intent changed");
        ensure!(fs::read(&backup_path)?==data,"fixture local safety copy changed");
        if restore {
            // No restart, lookup by name, alternate item, retry or cleanup.
            let mut d=[u32::MAX;8];
            let stage=unsafe{cs_restore_fixture_once(wide.as_ptr(),file.as_raw_handle(),pidl.as_ptr(),len,
                d.as_mut_ptr(),d.len() as u32)};
            ensure!(stage==0,"fixture Shell restore unverified stage {stage}, operation 0x{:08x}, query 0x{:08x}, aborted {}, pre {}, post {}, leaf {}, move 0x{:08x}, finish 0x{:08x}; no retry",
                d[0],d[1],d[2],d[3],d[4],d[5],d[6],d[7]);
            let mut restored=fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path)?;
            let mut observed:FILE_ID_INFO=unsafe{std::mem::zeroed()};
            ensure!(unsafe{GetFileInformationByHandleEx(restored.as_raw_handle() as _,FileIdInfo,
                (&mut observed as *mut FILE_ID_INFO).cast(),std::mem::size_of::<FILE_ID_INFO>() as u32)}!=0,
                "restored identity unavailable");
            ensure!(observed.VolumeSerialNumber==before.VolumeSerialNumber &&
                observed.FileId.Identifier==before.FileId.Identifier,"restored file differs from held original");
            cloudsync_base::managed_local_security::private_file(&path)?;
            held.clear();
            restored.read_to_end(&mut held)?;
            ensure!(held==data && blake3::hash(&held)==before_hash,"restored bytes changed");
            ensure!(fs::read(&arm_path)?==arm_bytes && fs::read(&backup_path)?==data,"fixture evidence changed");
        }
        Ok(())
    }
}
