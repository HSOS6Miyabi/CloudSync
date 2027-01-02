//! Tests of Files On-Demand that need a managed policy or an Explorer publisher.
//! The module itself is in cloudsync-engine.
pub use cloudsync_engine::cloud::*;
#[cfg(all(test,windows))]
mod windows{
    use cloudsync_engine::cloud::*;
    use cloudsync_base::{allow_roots::Binding,cloud_native::windows::{details,PIN_EXCLUDED},processor_policy::{Compression,Effective,Rule}};
    use anyhow::{ensure,Context,Result};
    use std::{fs,path::PathBuf};
    mod pin_reconcile_tests{
        use super::*;
    #[test]
    fn work_dir_excluded_placeholder_preserves_workspace_open_verify_and_detach() -> Result<()> {
        expose_placeholders()?;
        let dir = sync_root_tempdir("cs-work-excluded-")?;
        let root_raw = dir.path().join("root");
        std::fs::create_dir_all(&root_raw)?;
        let root = std::fs::canonicalize(&root_raw)?;
        let state = root.join(crate::model::WORK).join(crate::model::INTERNAL_INDEX);
        let w = crate::model::Workspace::open(&root, &state)?;
        let db = crate::index::Index::open(&state.join("index.db"), &root)?;
        let transient_tmp = w.work.join("publish-0123456789abcdef.tmp");
        let transient_stage = w.work.join("publish-0123456789abcdef");
        std::fs::write(&transient_tmp, b"staging-tmp")?;
        std::fs::write(&transient_stage, b"staging-body")?;

        let mut provider = Provider::start(&root, "http://127.0.0.1:9".into(), String::new())?;
        let excluded_items = [
            w.work.clone(),
            w.work.join("instance.lock"),
            state.clone(),
            state.join("instance.lock"),
            state.join(".cloudsync-index-v1"),
            state.join("index.db"),
        ];
        for p in &excluded_items {
            assert!(is_local_excluded_path(p), "expected local excluded placeholder: {}", p.display());
            let d = details(p)?.expect("placeholder details missing");
            assert_eq!(d.pin, PIN_EXCLUDED, "expected PIN_EXCLUDED on {}", p.display());
            assert!(!probe_pending_status(p, false).is_pending(), "expected non-pending on {}", p.display());
            let mut props = shell_read_item_properties(p)?;
            assert_eq!(props.sync_transfer_status.unwrap_or(0) & 0x127, 0x100, "expected STS_EXCLUDED on {}", p.display());
            // Windows Server takes the custom state but does not return it: CI
            // run 53190874681 waited 5 s on Server 2025, Windows 11 needs 0 ms.
            if unsafe { windows_sys::Win32::UI::Shell::IsOS(windows_sys::Win32::UI::Shell::OS_ANYSERVER) } != 0 {
                println!("NOT CHECKED on Windows Server: custom state 9001 on {}", p.display());
                continue;
            }
            // Explorer may return a state it accepted only after a while.
            let started = std::time::Instant::now();
            while !props.custom_states.iter().any(|cs| cs.id == 9001) {
                assert!(started.elapsed().as_secs() < 5, "expected custom state 9001 on {} within 5 s", p.display());
                std::thread::sleep(std::time::Duration::from_millis(50));
                props = shell_read_item_properties(p)?;
            }
            println!("custom state 9001 after {} ms on {}", started.elapsed().as_millis(), p.display());
        }
        assert!(!is_placeholder(&transient_tmp), "transient .tmp must remain plain file");
        assert!(!is_placeholder(&transient_stage), "transient publish-* stage must remain plain file");

        w.verify()?;
        let _ro = crate::index::Index::open_shared_readonly(&state.join("index.db"), &w)?;
        drop(_ro);
        let _shared = crate::model::Workspace::open_shared(&root, &state)?;
        drop(_shared);
        let _ = crate::managed_local_security::ordinary(&w.work, true)?;
        let _ = crate::managed_local_security::ordinary(&w.state, true)?;
        // Verify processor policy IPC/control accepts an owned local-excluded `.cloudsync-work\index`
        // (and returns processor_mask=3 for WPS transform backend) while still rejecting junctions.
        let cfg_dir = sync_root_tempdir("cs-work-excluded-cfg-")?;
        let wps_cfg = cfg_dir.path().join("wps-storage.json");
        std::fs::write(&wps_cfg, r#"{"backend":"wps","processor_family":"cloudsync","options":{}}"#)?;
        let snap = crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_get_with_storage(
            &root, &state, Some(&wps_cfg), None,
        )?;
        assert_eq!(snap["execution_scope"], "wps_storage_transforms");
        assert_eq!(snap["processor_mask"], 3);
        let junction_target = cfg_dir.path().join("junction-target");
        std::fs::create_dir_all(&junction_target)?;
        let junction_state = cfg_dir.path().join("junction-state");
        let _ = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(&junction_state)
            .arg(&junction_target)
            .output()?;
        assert!(
            crate::managed_local_profile::processor_policy_control::workspace_explorer_policy_get_with_storage(
                &root, &junction_state, Some(&wps_cfg), None,
            ).is_err(),
            "junction state directory must still be rejected"
        );
        let _ = std::fs::remove_dir(&junction_state);
        hide_local_directory(&w.work)?;

        // Active Workspace + Index open must still allow hydrate/revert/unregister cleanly.
        hydrate_tree(&root)?;
        provider.disconnect()?;
        drop(provider);
        revert_tree(&root, false)?;
        ensure_plain_tree(&root)?;
        unregister(&root)?;

        // Reopen Workspace after detach to verify metadata and locks remained intact.
        drop(db);
        drop(w);
        let w2 = crate::model::Workspace::open(&root, &state)?;
        w2.verify()?;
        Ok(())
    }
    }
    mod joint_publisher{
        use super::*;
        mod joint_queue_workspace_tests{
            use super::*;
    fn owned_plus_product_fixture()->Result<(tempfile::TempDir,crate::large_file_chunk_local::RootLease)> {
        ensure!(std::env::var("CLOUDSYNC_PLUS_PRODUCT_ACTUAL").as_deref()==Ok("1"));
        ensure!(std::env::var("CLOUDSYNC_CFAPI_TEST").as_deref()==Ok("1"));
        ensure!(std::env::var("CLOUDSYNC_EXPLORER_TEST").as_deref()==Ok("1"));
        ensure!(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").is_some());
        let parent=PathBuf::from(std::env::var_os("CLOUDSYNC_PLUS_PRODUCT_PARENT").context("owned test parent")?);
        ensure!(parent.is_absolute()&&parent.canonicalize()?==parent&&parent.read_dir()?.next().is_none());
        let lease=crate::large_file_chunk_local::RootLease::open(&parent)?;
        let mut dir=tempfile::Builder::new().prefix("plus-product-").tempdir_in(&parent)?;
        ensure!(dir.path().parent()==Some(parent.as_path()));
        dir.disable_cleanup(true);
        Ok((dir,lease))
    }

    #[test]
    #[ignore = "requires explicitly authorized fresh private Windows CF/Explorer fixture"]
    fn owned_v2_projected_display_actual() -> Result<()> {
        use crate::{cloud,explorer_joint_v3_publisher::create_private_dir,processor_policy::{Kind,Patch}};
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product projection fixture";
        let root=base.join("v2-root");let state=base.join("v2-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        ensure!(!cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?);
        write_verified_explorer_processor_policy(&state,Binding::new("native","plus-projection","owned").unwrap(),
            1,Effective::default(),vec![Rule{kind:Kind::File,path:"processor.bin".into(),
                patch:Patch{compress:Some(Compression::Zstd),..Default::default()}}],1,true)?;
        let mut provider=cloud::Provider::start_with_options(&root,"http://127.0.0.1:9".into(),
            "owned-plus-projection".into(),false,true)?;
        let mut item_ids=Vec::new();
        let v2=(||->Result<()>{
            let q=cloud::shell_query_sync_root(&root)?;
            ensure!(q.by_id_property_ids==[1,2,3,4,5,6]&&q.by_folder_property_ids==q.by_id_property_ids);
            let mut publisher=cloud::JointWorkspacePublisher::open_fresh_if_configured(&root,&state)?.context("V2 queue")?;
            for (name,excluded,expected) in [
                ("plain.bin",false,vec![]),
                ("processor.bin",false,vec![(4u8,242u16),(6,244)]),
                ("excluded.bin",true,vec![(1,231)]),
            ]{
                let file=root.join(name);fs::write(&file,PAYLOAD)?;
                if excluded{
                    // Match the existing V2 service_policy/native restart fixture.
                    use std::os::windows::ffi::OsStrExt;
                    unsafe extern "C" {
                        fn cs_cache_policy(path:*const u16,id:*const u8,len:u32,action:i32)->i32;
                    }
                    let path:Vec<u16>=file.as_os_str().encode_wide().chain([0]).collect();
                    let hr=unsafe{cs_cache_policy(path.as_ptr(),std::ptr::null(),0,1)};
                    ensure!(hr>=0,"owned V2 exclusion: {hr:#x}");
                    ensure!(cloud::placeholder_is_excluded(&file)?==Some(true));
                    crate::platform::publish_file_feedback(&file,crate::platform::FileFeedback::Excluded);
                    let flags=cloud::shell_read_sync_flags(&file)?.unwrap_or_default();
                    ensure!(flags&0x104==0x100,"owned V2 exclusion flags={flags:#x}");
                }
                let id=cloud::file_id(&file)?;item_ids.push((file.clone(),id.clone()));
                ensure!(publisher.publish_item(&root,&state,"epoch",name,"v1",excluded,&JointBadgeEvidence::KnownAbsent)?);
                let observed=super::super::shell_read_joint_custom_states(&root,&file)?.context("V2 exact strict display")?;
                ensure!(matches_joint_readback(&observed,&expected));
                let public=cloud::shell_read_item_properties(&file)?;
                ensure!(public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(&file)?==id);
                ensure!(!publisher.publish_item(&root,&state,"epoch",name,"v1",excluded,&JointBadgeEvidence::KnownAbsent)?);
                println!("PLUS_PRODUCT_V2 {name} exact={expected:?}");
            }
            Ok(())
        })();
        ensure!(cloud::file_id(&root)?==root_id);
        if let Err(error)=provider.disconnect(){std::mem::forget(provider);return Err(error);}
        drop(provider);
        ensure!(cloud::file_id(&root)?==root_id&&cloud::owned_root(&root)?&&cloud::explorer_registered(&root)?);
        cloud::revert_tree(&root,false)?;
        ensure!(cloud::file_id(&root)?==root_id);
        cloud::unregister(&root)?;
        let q=cloud::shell_query_sync_root(&root)?;
        ensure!(!q.registry_present&&!q.by_id_found&&!q.by_folder_found&&q.cf_definitely_absent&&cloud::file_id(&root)?==root_id);
        for (file,id) in &item_ids{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        v2?;ensure!(item_ids.len()==3);lease.verify()?;
        println!("PLUS_PRODUCT_V2_RETIRED four-way absence same physical items and content preserved; no pixels");
        Ok(())
    }

    #[test]
    #[ignore = "requires explicitly authorized fresh private Windows CF/Explorer fixture"]
    fn owned_v3_projected_display_actual() -> Result<()> {
        use crate::{cloud,explorer_joint_v3_publisher::{create_private_dir,JointV3RootOwner,
            JointV3ConfiguredPolicy,read_joint_v3_custom_states_strict}};
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product projection fixture";
        let root=base.join("v3-root");let state=base.join("v3-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        let mut owner=JointV3RootOwner::register_fresh_root(&state,&root)?;
        let mut item_ids=Vec::new();
        let v3=(||->Result<()>{
            owner.connect_cf()?;
            let q=cloud::shell_query_sync_root(&root)?;
            ensure!(q.by_id_property_ids==[1,2,3,4,5,6,7]&&q.by_folder_property_ids==q.by_id_property_ids);
            for (name,policy,expected) in [
                ("plain.bin",JointV3ConfiguredPolicy::included_plain(),vec![]),
                ("processor.bin",JointV3ConfiguredPolicy{crypt_configured:true,..Default::default()},vec![(3u8,241u16)]),
                ("excluded.bin",JointV3ConfiguredPolicy{included:false,..Default::default()},vec![(1,231)]),
            ]{
                let file=root.join(name);fs::write(&file,PAYLOAD)?;
                let id=cloud::file_id(&file)?;item_ids.push((file.clone(),id.clone()));
                let receipt=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(receipt.published_resources==expected&&!receipt.id5_published&&!receipt.id7_published);
                let observed=read_joint_v3_custom_states_strict(&root,&file)?;
                ensure!(observed==receipt.readback_states&&matches_joint_readback(&observed,&expected));
                let public=cloud::shell_read_item_properties(&file)?;
                ensure!(public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(&file)?==id);
                let again=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(again.ack_digest==receipt.ack_digest&&again.published_resources==receipt.published_resources);
                println!("PLUS_PRODUCT_V3 {name} exact={expected:?}");
            }
            Ok(())
        })();
        ensure!(cloud::file_id(&root)?==root_id);
        let retired=owner.retire_and_unregister()?;
        ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent&&retired.plain_tree_verified);
        ensure!(cloud::file_id(&root)?==root_id);
        for (file,id) in &item_ids{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        v3?;ensure!(item_ids.len()==3);lease.verify()?;
        println!("PLUS_PRODUCT_V3_RETIRED four-way absence same physical items and content preserved; policy-only, no pixels");
        Ok(())
    }

    // Independent visual-only acceptance. Deliberately not called by the
    // ordinary product fixture, and never a substitute for its strict PKEY test.
    #[test]
    #[ignore = "requires independently authorized fresh private V3 Explorer Details capture"]
    fn owned_v3_projected_details_visual() -> Result<()> {
        use crate::{cloud, explorer_joint_v3_publisher::{create_private_dir,JointV3RootOwner,
            JointV3ConfiguredPolicy,read_joint_v3_custom_states_strict,observe_joint_v3_registration,owned_root_joint_v3}};
        use std::io::{BufRead,Read,Write};
        use std::time::Duration;
        ensure!(std::env::var("CLOUDSYNC_PLUS_VISUAL_ACTUAL").as_deref()==Ok("EXACT_OWNED_V3_DETAILS"));
        let (dir,lease)=owned_plus_product_fixture()?;
        let base=dir.path().canonicalize()?;
        const PAYLOAD:&[u8]=b"owned product visual projection fixture";
        let root=base.join("v3-visual-root");
        let state=base.join("v3-visual-state");
        create_private_dir(&root)?;create_private_dir(&state)?;
        let root_id=cloud::file_id(&root)?;
        let mut owner=JointV3RootOwner::register_fresh_root(&state,&root)?;
        let generation=owner.registration_generation_hex();
        let mut files=Vec::new();
        let capture=(||->Result<()>{
            owner.connect_cf()?;
            owner.verify_live_owner()?;
            let q=cloud::shell_query_sync_root(&root)?;
            let verify_v3_registration=|owner:&JointV3RootOwner,sample:&cloud::SyncRootQueryReport|->Result<()>{
                // Generic shell diagnostic calls legacy/V2 cs_root_owned. A
                // genuine V3 identity must fail that decoder with S_FALSE;
                // it is not absence or evidence for V3. The explicit V3
                // observation verifies both WinRT views/definitions/contexts
                // and the held CF binding twice, plus current owner authority.
                owner.verify_live_owner()?;
                let observed=observe_joint_v3_registration(&root)?.context("current V3 live registration")?;
                let observed_hex=observed.generation.iter().map(|b|format!("{b:02x}")).collect::<String>();
                let same_generation=observed_hex==generation;
                let same_root=format!("{:x}:{:x}",observed.root_volume,observed.root_file)==root_id;
                let actual_v3_owned=owned_root_joint_v3(&root,Some(&observed.generation),observed.root_volume,observed.root_file)?;
                println!("PLUS_VISUAL_V3_QUERY legacy_cf_hr={} legacy_cf_owned={} cf_absent={} registry={} registry_hr={} by_id_hr={} by_folder_hr={} exact_v3_owned={} same_generation={} same_root={}",
                    sample.cf_owned_hr,sample.cf_owned,sample.cf_definitely_absent,sample.registry_present,sample.registry_hr,sample.by_id_hr,sample.by_folder_hr,actual_v3_owned,same_generation,same_root);
                ensure!(!sample.cf_owned&&sample.cf_owned_hr==1&&!sample.cf_definitely_absent);
                ensure!(sample.registry_present&&sample.registry_hr==0&&sample.by_id_found&&sample.by_id_hr==0&&sample.by_folder_found&&sample.by_folder_hr==0&&
                    !sample.by_id_id.is_empty()&&sample.by_id_id==sample.expected_id&&sample.by_id_id==sample.by_folder_id&&
                    sample.by_id_property_ids==[1,2,3,4,5,6,7]&&sample.by_folder_property_ids==sample.by_id_property_ids);
                ensure!(same_generation&&same_root&&actual_v3_owned);
                Ok(())
            };
            verify_v3_registration(&owner,&q)?;
            for (name,policy,expected) in [
                ("01-plain.bin",JointV3ConfiguredPolicy::included_plain(),vec![]),
                ("02-processor.bin",JointV3ConfiguredPolicy{crypt_configured:true,..Default::default()},vec![(3u8,241u16)]),
                ("03-excluded.bin",JointV3ConfiguredPolicy{included:false,..Default::default()},vec![(1,231)]),
            ] {
                let file=root.join(name);
                fs::write(&file,PAYLOAD)?;
                let id=cloud::file_id(&file)?;
                files.push((file.clone(),id.clone(),expected.clone()));
                let receipt=owner.publish_configured_policy_only(&file,&policy,None)?;
                ensure!(receipt.published_resources==expected&&!receipt.id5_published&&!receipt.id7_published);
            }
            let verify=||->Result<()>{
                lease.verify()?;
                ensure!(cloud::file_id(&root)?==root_id);
                owner.verify_live_owner()?;
                let now=cloud::shell_query_sync_root(&root)?;
                verify_v3_registration(&owner,&now)?;
                ensure!(now.by_id_id==q.by_id_id&&now.by_folder_id==q.by_folder_id);
                for (file,id,expected) in &files{
                    let observed=read_joint_v3_custom_states_strict(&root,file)?;
                    let public=cloud::shell_read_item_properties(file)?;
                    ensure!(matches_joint_readback(&observed,expected)&&public.custom_provider_fqid==q.by_id_id&&public.custom_states==observed&&cloud::file_id(file)?==*id);
                }
                Ok(())
            };
            verify()?;
            let ready=serde_json::json!({
                "stage":"ready","generation":generation,"root":root,"root_id":root_id,
                "fqid":q.by_id_id,"files":files.iter().map(|(path,id,expected)|serde_json::json!({"path":path,"file_id":id,"projected":expected})).collect::<Vec<_>>(),
                "policy_only":true,"native_registered_ids":[1,2,3,4,5,6,7]
            });
            println!("PLUS_VISUAL_JSON:{ready}");
            std::io::stdout().flush()?;
            let (tx,rx)=std::sync::mpsc::sync_channel(1);
            // Detached reader may wait for EOF; no retry or forced termination.
            // Only the bounded message can authorize acceptance, never publication.
            std::thread::spawn(move||{
                let mut line=Vec::new();
                let result=std::io::stdin().lock().take(128).read_until(b'\n',&mut line)
                    .map(|_|line);
                let _=tx.send(result);
            });
            let line=rx.recv_timeout(Duration::from_secs(90))??;
            let text=std::str::from_utf8(&line)?;
            ensure!(text==format!("capture-complete:{generation}\n"),"visual capture not confirmed");
            // Controller must have restored/closed only its owned view and
            // released its no-delete leases before sending the exact token.
            verify()?;
            Ok(())
        })();
        // Even failed capture is not fixture success. Normal own-root retirement
        // remains mandatory; no alternate root, forced unregister or retry.
        ensure!(cloud::file_id(&root)?==root_id);
        let retired=owner.retire_and_unregister()?;
        ensure!(retired.registry_absent&&retired.winrt_by_id_absent&&retired.winrt_by_folder_absent&&retired.cf_definitely_absent&&retired.plain_tree_verified);
        ensure!(cloud::file_id(&root)?==root_id);
        for (file,id,_) in &files{ensure!(cloud::file_id(file)?==*id&&fs::read(file)?==PAYLOAD);}
        lease.verify()?;
        let complete=capture.is_ok();
        println!("PLUS_VISUAL_JSON:{}",serde_json::json!({"stage":"retired","generation":generation,
            "registry_absent":retired.registry_absent,"by_id_absent":retired.winrt_by_id_absent,
            "by_folder_absent":retired.winrt_by_folder_absent,"cf_absent":retired.cf_definitely_absent,
            "plain_tree":retired.plain_tree_verified,"content_unchanged":true,"capture_confirmed":complete}));
        capture?;
        ensure!(files.len()==3);
        Ok(())
    }
        }
    }
}
