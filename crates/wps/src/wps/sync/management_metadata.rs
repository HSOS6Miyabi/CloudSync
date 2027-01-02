//! Thin WPS adapter for the common unqualified stored-object observation.
//! Existing owner and saved-session-only GET transport; no sync scan, payload,
//! new lock, cache refresh or mutation. Only explicit selected-folder requests.
use super::{scope_binding, Root, WpsSync};
use anyhow::{ensure,Context,Result};
use cloudsync_base::storage_object_metadata::UnqualifiedStoredObjectMetadata;
use wps365_sdk::client::{FreshCodecReadOnlyOwnerV2,LoginInfo,CommitMetadataObservation};
use wps365_sdk::WpsFile;
use serde_json::Value;

impl WpsSync {
    /// `relative` is an exact raw stored path below the sole selected folder,
    /// not a local display/codec path. This does not qualify a history action.
    pub(crate) fn observe_management_existing_object(&self,relative:&str)->Result<UnqualifiedStoredObjectMetadata>{
        self.processor_family.cloudsync()?;
        self.processor_family.verify_workspace(&self.w,&self.family_config)?;
        ensure!(self.seed_only_scope.is_none()&&self.options.scope=="folders"&&self.roots.len()==1,
            "WPS management observation requires an existing single selected folder owner");
        let root=&self.roots[0];
        ensure!(root.group_id>0&&root.folder_id>0,"WPS selected positive folder unavailable");
        let binding:String=self.db.query_row("SELECT value FROM wps_meta WHERE key='binding'",[],|r|r.get(0))?;
        ensure!(binding.len()==64&&binding.bytes().all(|b|b.is_ascii_digit()||matches!(b,b'a'..=b'f')),
            "WPS current authenticated owner binding unavailable");
        // Existing SDK contract requires the explicit readonly saved-session
        // opt-in/reference. No password/login/renewal fallback or config edit.
        let reader=FreshCodecReadOnlyOwnerV2::from_config_saved_session_only(&self.family_config,
            |reference|std::env::var(reference).map_err(|_|anyhow::anyhow!("WPS saved-session observation unavailable")))?;
        let check_account=|login:&LoginInfo|->Result<()>{
            ensure!(scope_binding(login,&self.options,&self.roots)?==binding,"WPS management account/root binding changed");Ok(())
        };
        let result=observe_existing(root,relative,|folder|{
            let (login,meta,rows)=reader.observe_directory_children_v2(root.group_id,folder)?;
            check_account(&login)?;Ok((meta,rows))
        },|row|reader.corroborate_existing_file_metadata_v2(row))?;
        check_account(&reader.authenticate_readonly_v2()?)?;
        self.processor_family.verify_workspace(&self.w,&self.family_config)?;
        Ok(result)
    }
}

fn observe_existing(root:&Root,relative:&str,
    mut children:impl FnMut(i64)->Result<(Value,Vec<WpsFile>)>,
    mut leaf_metadata:impl FnMut(&WpsFile)->Result<CommitMetadataObservation>)->Result<UnqualifiedStoredObjectMetadata>{
    ensure!(cloudsync_base::model::valid_path(relative)&&relative.split('/').count()<=128,
        "invalid WPS raw stored path");
    ensure!(root.group_id>0&&root.folder_id>0,"invalid WPS selected folder");
    let mut seen=std::collections::BTreeSet::from([root.folder_id]);
    let mut folder=root.folder_id;
    let mut prior:Option<WpsFile>=None;
    let mut parts=relative.split('/').peekable();
    while let Some(name)=parts.next(){
        let (meta,rows)=children(folder)?;
        let number=|key:&str|meta.get(key).and_then(Value::as_i64);
        ensure!(number("id")==Some(folder)&&number("groupid")==Some(root.group_id)
            &&meta.get("ftype").and_then(Value::as_str)==Some("folder")
            &&meta.get("deleted").and_then(Value::as_bool)==Some(false),"WPS observed folder differs");
        if let Some(expected)=prior.as_ref(){
            ensure!(number("parentid")==Some(expected.parentid)&&number("fver")==Some(expected.fver)
                &&meta.get("fname").and_then(Value::as_str)==Some(expected.fname.as_str()),
                "WPS ancestor changed after its observed parent listing");
        }
        let folded=name.to_lowercase();
        let mut named=rows.iter().filter(|row|row.fname.to_lowercase()==folded);
        let row=named.next().context("WPS observed object missing")?;
        ensure!(named.next().is_none()&&row.fname==name&&row.groupid==root.group_id&&row.parentid==folder
            &&row.id>0&&!row.deleted&&seen.insert(row.id)
            &&rows.iter().filter(|other|other.id==row.id).count()==1,
            "WPS observed object alias, duplicate, foreign or cyclic identity");
        if parts.peek().is_some(){
            ensure!(row.ftype=="folder"&&row.fver>=0,"WPS ancestor is not an exact ordinary folder");
            folder=row.id;prior=Some(row.clone());continue;
        }
        ensure!(row.ftype=="file"&&row.fver>0&&row.fsize>=0,"WPS observed object is not an exact ordinary file");
        let actual=leaf_metadata(row)?;
        ensure!(actual.group_id==root.group_id&&actual.file_id==row.id&&actual.version==row.fver,
            "WPS observed native file generation changed");
        // fver is a generation only, not a conditional validator. Root and
        // parent are actual group-qualified numeric native identities.
        let id=|object|format!("wps:{}:{object}",root.group_id);
        let result=UnqualifiedStoredObjectMetadata{relative:relative.into(),root_id:id(root.folder_id),
            parent_id:id(folder),object_id:id(row.id),version:row.fver.to_string(),stored_bytes:row.fsize as u64,condition:None};
        result.validate()?;return Ok(result);
    }
    anyhow::bail!("WPS stored leaf absent")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn row(parent:i64,id:i64,name:&str,folder:bool)->WpsFile{WpsFile{id,groupid:7,parentid:parent,fname:name.into(),
        fver:9,ftype:if folder{"folder"}else{"file"}.into(),fsize:if folder{0}else{12},..WpsFile::default()}}
    fn metadata(row:&WpsFile)->CommitMetadataObservation{CommitMetadataObservation{file_id:row.id,group_id:row.groupid,
        version:row.fver,parent_id:Some(row.parentid),name:Some(row.fname.clone()),size:Some(row.fsize as u64),sha1:None,mtime:None,kind:Some(row.ftype.clone()),deleted:Some(false)}}
    #[test]
    fn management_wps_ordinary_exact_folder_chain_and_leaf_version(){
        let root=Root{display:"selected".into(),group_id:7,folder_id:1};
        let run=|fault:u8|observe_existing(&root,"dir/leaf.txt",|folder|match folder{
            1=>Ok((json!({"id":1,"groupid":7,"ftype":"folder","deleted":false}),vec![row(1,2,"dir",true)])),
            2=>{let mut leaves=vec![row(2,3,"leaf.txt",false)];if fault==1{leaves.push(row(2,4,"LEAF.TXT",false));}
                if fault==2{leaves[0].groupid=8;}
                Ok((json!({"id":2,"groupid":7,"ftype":"folder","deleted":false,"parentid":if fault==3{99}else{1},"fver":9,"fname":"dir"}),leaves))},
            _=>anyhow::bail!("unselected folder requested"),
        },|row|{let mut meta=metadata(row);if fault==4{meta.version+=1;}Ok(meta)});
        let actual=run(0).unwrap();assert_eq!(actual.root_id,"wps:7:1");assert_eq!(actual.parent_id,"wps:7:2");
        assert_eq!(actual.object_id,"wps:7:3");assert_eq!(actual.version,"9");assert_eq!(actual.stored_bytes,12);assert!(actual.condition.is_none());
        for fault in 1..=4{assert!(run(fault).is_err());}
    }
}

#[cfg(all(test, feature="owned-wps-loopback-fixture"))]
#[test]
fn management_wps_actual_loopback_is_get_only_and_refuses_native_version_or_account_drift()->Result<()> {
    use std::io::{BufRead,BufReader,Write};
    use std::time::{Duration,Instant};
    use serde_json::json;
    for fault in 0..=2{
        let listener=std::net::TcpListener::bind("127.0.0.1:0")?;
        let reader=FreshCodecReadOnlyOwnerV2::from_owned_loopback_fixture(&listener,"wps_sid=synthetic-management")?;
        listener.set_nonblocking(true)?;
        let server=std::thread::spawn(move||->Result<usize>{
            let deadline=Instant::now()+Duration::from_secs(10);
            let expected=if fault==1{6}else{7};
            let paths=["/api/v3/islogin","/api/v5/files/1/metadata","/api/v5/groups/7/files","/api/v5/files/1/metadata","/api/v3/islogin","/api/v5/files/3/metadata","/api/v3/islogin"];
            let mut calls=0;
            while calls<expected {
                let (mut sock,_)=match listener.accept(){
                    Ok(pair)=>pair,
                    Err(e) if e.kind()==std::io::ErrorKind::WouldBlock&&Instant::now()<deadline=>{
                        std::thread::sleep(Duration::from_millis(5));continue},
                    Err(e)=>return Err(e.into()),
                };
                // On Windows the accepted connection inherits the mode of the listener.
                sock.set_nonblocking(false)?;
                sock.set_read_timeout(Some(Duration::from_secs(2)))?;
                let mut input=BufReader::new(&sock);let mut line=String::new();input.read_line(&mut line)?;
                let mut request=line.split_ascii_whitespace();ensure!(request.next()==Some("GET"),"non-GET management request");
                let target=request.next().context("missing fixture target")?;
                ensure!(target.split('?').next()==Some(paths[calls]),"unexpected WPS observation path");
                if calls==2{ensure!(target.contains("parentid=1")&&target.contains("offset=0"),"wrong selected directory query");}
                let mut cookie=false;loop{line.clear();input.read_line(&mut line)?;if line=="\r\n"||line.is_empty(){break}
                    if line.to_ascii_lowercase().starts_with("cookie:"){cookie=line.contains("wps_sid=synthetic-management");}}
                ensure!(cookie,"fixture saved-session binding absent");drop(input);
                let body=match calls {
                    0|4|6=>json!({"result":"ok","userid":if fault==2&&calls==6{10}else{9},"companyid":0,"is_company_account":false}),
                    1|3=>json!({"result":"ok","fileinfo":{"id":1,"groupid":7,"parentid":0,"fver":4,"fname":"selected","ftype":"folder","deleted":false}}),
                    2=>json!({"result":"ok","next_offset":-1,"files":[{"id":3,"groupid":7,"parentid":1,"fver":9,"fname":"leaf.txt","ftype":"file","fsize":12,"mtime":21,"deleted":false}]}),
                    5=>json!({"result":"ok","fileinfo":{"id":3,"groupid":7,"parentid":1,"fver":if fault==1{10}else{9},"fname":"leaf.txt","ftype":"file","fsize":12,"mtime":21,"deleted":false}}),
                    _=>unreachable!(),
                }.to_string();
                write!(sock,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body)?;
                sock.flush()?;calls+=1;
            }
            Ok(calls)
        });
        let root=Root{display:"selected".into(),group_id:7,folder_id:1};
        let check_account=|login:&LoginInfo|->Result<()>{ensure!(login.userid==9&&login.companyid==0,"fixture account changed");Ok(())};
        let actual=(||->Result<UnqualifiedStoredObjectMetadata>{
            let value=observe_existing(&root,"leaf.txt",|folder|{
                let (login,meta,rows)=reader.observe_directory_children_v2(7,folder)?;
                check_account(&login)?;Ok((meta,rows))
            },|row|reader.corroborate_existing_file_metadata_v2(row))?;
            check_account(&reader.authenticate_readonly_v2()?)?;Ok(value)
        })();
        let calls=server.join().expect("WPS fixture thread")?;
        assert_eq!(calls,if fault==1{6}else{7});
        if fault==0{let value=actual?;assert_eq!(value.object_id,"wps:7:3");assert_eq!(value.version,"9");assert_eq!(value.stored_bytes,12);assert!(value.condition.is_none());}
        else{assert!(actual.is_err());}
    }
    Ok(())
}
