#![cfg(windows)]

// One new visual-only scope. Actual ordinary V2 provider, real durable queue
// and exact PKEY readback of five policy glyphs. Test fixture policy is enabled
// config, NOT evidence any real file was compressed/encrypted/packed. No ID7,
// no restart, provider account, transport, actual content transform or fake PKEY.
use anyhow::{ensure,Context,Result};
use cloudsync::{allow_roots::Binding,cloud,processor_policy::{Compression,Effective,Kind,NameMode,Patch,Rule}};
use std::{fs,io::{self,BufRead,Write},path::Path,sync::mpsc,time::Duration};
const REL:&str="vault/sample.txt";
const CONTENT:&[u8]=b"CloudSync visual policy-only synthetic file\n";
fn report(value:serde_json::Value)->Result<()> {
    let mut out=io::stdout().lock();writeln!(out,"WIDE_POLICY_JSON:{}",serde_json::to_string(&value)?)?;out.flush()?;Ok(())
}
fn identity(root:&Path,file:&Path,root_id:&str,file_id:&str)->Result<()> {
    ensure!(root.canonicalize()?==root&&file.canonicalize()?==file&&
        cloud::file_id(root)?==root_id&&cloud::file_id(file)?==file_id,"wide fixture identity changed");
    Ok(())
}
#[test]
#[ignore="requires authorized isolated interactive desktop, current native module and new exact owned visual controller"]
fn registered_joint_same_file_wide_policy_visual()->Result<()> {
    for name in ["CLOUDSYNC_CFAPI_TEST","CLOUDSYNC_EXPLORER_TEST","CLOUDSYNC_WIDE_POLICY_VISUAL"] {
        ensure!(std::env::var(name).as_deref()==Ok("1"),"explicit owned visual opt-in required");
    }
    let parent=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_WIDE_POLICY_PARENT").context("private controller parent")?);
    ensure!(parent.is_absolute()&&parent.canonicalize()?==parent&&std::env::temp_dir().canonicalize()?==parent&&
        parent.file_name().is_some_and(|n|n.to_string_lossy().starts_with("cs-wide-owned-")),
        "dedicated exact temporary parent required");
    let desktop=std::path::PathBuf::from(std::env::var_os("CLOUDSYNC_DESKTOP_ICON_EXE").context("desktop")?);
    ensure!(desktop.is_absolute()&&desktop.canonicalize()?==desktop&&desktop.is_file(),"current native module required");
    let mut token=[0u8;32];getrandom::fill(&mut token).map_err(|e|anyhow::anyhow!("visual fixture token: {e}"))?;
    let token=blake3::Hash::from_bytes(token).to_hex().to_string();
    ensure!(token.bytes().any(|b|b!=b'0'),"empty visual token");
    let mut fixture=tempfile::Builder::new().prefix("cs-wide-policy-").tempdir_in(&parent)?;
    let base=fixture.path().canonicalize()?;
    ensure!(base.parent()==Some(parent.as_path()),"fixture escaped isolated temporary parent");
    fixture.disable_cleanup(true);
    let root=base.join("root");let state=base.join("state");
    fs::create_dir(&root)?;fs::create_dir(&state)?;fs::create_dir(root.join("vault"))?;
    let file=root.join(REL);fs::write(&file,CONTENT)?;
    let root_id=cloud::file_id(&root)?;let file_id=cloud::file_id(&file)?;
    identity(&root,&file,&root_id,&file_id)?;
    ensure!(!cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?,"fixture registration already present");
    cloud::write_verified_explorer_processor_policy(&state,
        Binding::new("native","wide-policy-visual","isolated").map_err(|_|anyhow::anyhow!("visual fixture binding"))?,1,Effective::default(),
        vec![Rule{kind:Kind::Directory,path:"vault".into(),patch:Patch{content_crypt:Some(true),name:Some(NameMode::Plain),
            compress:Some(Compression::Zstd),pack:Some(true),self_preview:Some(true)},}],1,true)?;
    let (tx,rx)=mpsc::channel();
    std::thread::spawn(move||{for line in io::stdin().lock().lines(){let Ok(line)=line else{break};if tx.send(line).is_err(){break}}});
    let wait=|phase:&str|->Result<()>{
        ensure!(rx.recv_timeout(Duration::from_secs(90))?==format!("{phase}:{token}"),"owned visual phase token mismatch");Ok(())
    };
    // Controller must create only its own exact Explorer HWND for this path.
    // Token synchronization never grants registration authority: that comes
    // from the explicit test opt-ins and independently qualified parent/host.
    report(serde_json::json!({"stage":"prepared","token":token,"base":base,"root":root,"target":file,
        "directory":root.join("vault"),"root_id":root_id,"file_id":file_id,"policy_only":true}))?;
    wait("owned-window")?;identity(&root,&file,&root_id,&file_id)?;
    ensure!(!cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?,"fixture changed before registration");
    // The existing normal provider enters actual CF/Shell V2 once. Explicit
    // loopback-discard URL has no real account or remote file operation.
    let mut provider=cloud::Provider::start_with_options(&root,"http://127.0.0.1:9".into(),
        "isolated-wide-policy-visual".into(),false,true)?;
    let observed=(||->Result<()>{
        let q=cloud::shell_query_sync_root(&root)?;
        ensure!(q.by_id_found&&q.by_folder_found&&q.by_id_id==q.by_folder_id&&
            q.by_id_property_ids==[1,2,3,4,5,6]&&q.by_folder_property_ids==q.by_id_property_ids&&
            cloud::shell_joint_schema_qualified(&root)?,"actual six-definition root unavailable");
        let mut queue=cloud::JointWorkspacePublisher::open_fresh_if_configured(&root,&state)?
            .context("actual joint queue unavailable")?;
        ensure!(queue.publish_item(&root,&state,"wide-policy-visual-epoch",REL,"v1",false,
            &cloud::JointBadgeEvidence::KnownAbsent)?,"actual queue did not ACK same-file vector");
        let read=||->Result<cloud::ShellItemProperties>{
            identity(&root,&file,&root_id,&file_id)?;
            let p=cloud::shell_read_item_properties(&file)?;
            let ids=p.custom_states.iter().map(|s|s.id).collect::<Vec<_>>();
            ensure!(ids==[1,3,4,5,6]&&p.custom_provider_fqid==q.by_id_id,"actual same-file policy vector differs");
            for (entry,resource) in p.custom_states.iter().zip([202,241,242,243,244]){
                ensure!(entry.id_raw==entry.id.to_string()&&!entry.value.is_empty()&&
                    entry.icon_reference.ends_with(&format!(",-{resource}")),"actual custom property shape differs");
            }
            Ok(p)
        };
        let before=read()?;
        report(serde_json::json!({"stage":"ready","token":token,"base":base,"root":root,"target":file,
            "directory":root.join("vault"),"root_id":root_id,"file_id":file_id,"fqid":before.custom_provider_fqid,
            "properties":before,"policy_only":true,"actual_queue_ack":true,"id7":false}))?;
        wait("capture-complete")?;
        let after=read()?;
        ensure!(after.custom_provider_fqid==before.custom_provider_fqid&&after.custom_states==before.custom_states,
            "actual policy vector changed while controller captured");
        drop(queue);Ok(())
    })();
    // On missing capture/row drift, still naturally disconnect only this
    // exact owned provider, then exact normal V2 retirement. Unknown ownership
    // retains the fixture; no force, replay or deletion on failure.
    identity(&root,&file,&root_id,&file_id)?;
    ensure!(cloud::owned_root(&root)?&&cloud::explorer_registered(&root)?,"fixture owner drift before cleanup");
    if let Err(error)=provider.disconnect(){std::mem::forget(provider);return Err(error)}
    identity(&root,&file,&root_id,&file_id)?;
    ensure!(cloud::owned_root(&root)?&&cloud::explorer_registered(&root)?,"fixture owner drift after disconnect");
    cloud::revert_tree(&root,false)?;
    identity(&root,&file,&root_id,&file_id)?;
    cloud::unregister(&root)?;
    let after=cloud::shell_query_sync_root(&root)?;
    ensure!(!after.registry_present&&after.cf_definitely_absent&&!after.by_id_found&&!after.by_folder_found&&
        !cloud::owned_root(&root)?&&!cloud::explorer_registered(&root)?,"fixture retirement not exact");
    ensure!(fs::read(&file)?==CONTENT,"fixture content changed");
    identity(&root,&file,&root_id,&file_id)?;
    report(serde_json::json!({"stage":"retired","token":token,"root_id":root_id,"file_id":file_id,
        "native_absence":true,"content_unchanged":true,"policy_only":true,"capture_stage_passed":observed.is_ok()}))?;
    // Retain evidence even after successful cleanup until exact controller
    // receipt and review. No automatic removal of evidence on any failure.
    observed
}
