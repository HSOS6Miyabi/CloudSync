  // Insert only within managed_local_security::platform (Windows), before its
  // final brace. Explicit ignored diagnostic; not a production qualification
  // change, no authority change, no replacement or owner/ACL mutation.
  #[cfg(test)]
  #[test]
  #[ignore = "explicit disposable hosted Windows owner diagnostic"]
  fn hosted_created_fixture_owner_boolean_diagnostic()->Result<()> {
   use windows_sys::Win32::Security::{TokenOwner,TOKEN_OWNER};
   ensure!(std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true")
    &&std::env::var("RUNNER_ENVIRONMENT").as_deref()==Ok("github-hosted")
    &&std::env::var("CLOUDSYNC_OWN_OWNER_DIAGNOSTIC").as_deref()==Ok("1"),
    "explicit disposable hosted fixture only");
   let user=user_sid()?;
   let mut token:HANDLE=null_mut();
   ensure!(unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)}!=0,
    "diagnostic token query failed");
   let token=Handle(token);
   let mut n=0u32;
   unsafe{GetTokenInformation(token.0,TokenOwner,null_mut(),0,&mut n);}
   ensure!(n as usize>=size_of::<TOKEN_OWNER>()&&n<=65536,"diagnostic default owner unavailable");
   let mut data=vec![0usize;(n as usize+size_of::<usize>()-1)/size_of::<usize>()];
   ensure!(unsafe{GetTokenInformation(token.0,TokenOwner,data.as_mut_ptr().cast(),n,&mut n)}!=0,
     "diagnostic default owner query failed");
   let default_owner=unsafe{(*(data.as_ptr() as *const TOKEN_OWNER)).Owner};
   ensure!(!default_owner.is_null()&&unsafe{IsValidSid(default_owner)}!=0,
     "diagnostic default owner invalid");
   println!("OWN_OWNER_DIAGNOSTIC token_default_is_user={}",
     unsafe{EqualSid(default_owner,user.sid)}!=0);
   fn observe(p:&Path,dir:bool,user:PSID,default_owner:PSID)->Result<(bool,bool,bool,bool)>{
    ordinary(p,dir)?;
    let h=handle(p)?;
    let m=h.metadata()?;
    ensure!((if dir{m.is_dir()}else{m.is_file()})&&m.file_attributes()&0x400==0,
      "diagnostic held object type");
    let(mut owner,mut acl,mut sd):(PSID,*mut ACL,*mut c_void)=(null_mut(),null_mut(),null_mut());
    let error=unsafe{GetSecurityInfo(h.as_raw_handle() as _,SE_FILE_OBJECT,
      OWNER_SECURITY_INFORMATION|DACL_SECURITY_INFORMATION,&mut owner,null_mut(),&mut acl,null_mut(),&mut sd)};
    let _free=Local(sd);
    ensure!(error==0&&!sd.is_null()&&!owner.is_null()&&unsafe{IsValidSid(owner)}!=0,
      "diagnostic security descriptor query failed");
    let(mut control,mut revision)=(0u16,0u32);
    ensure!(unsafe{GetSecurityDescriptorControl(sd,&mut control,&mut revision)}!=0,
      "diagnostic descriptor control unavailable");
    Ok((unsafe{EqualSid(owner,user)}!=0,unsafe{EqualSid(owner,default_owner)}!=0,
      !acl.is_null(),control&SE_DACL_PROTECTED!=0))
   }
   fn emit(label:&'static str, f:Result<(bool,bool,bool,bool)>)->Result<()>{
    // Static labels and bools only. No path, SID, DACL or error details.
    let (same_user,same_default,dacl_present,protected)=f.map_err(|_|anyhow::anyhow!("diagnostic object query failed"))?;
    println!("OWN_OWNER_DIAGNOSTIC {label} owner_is_user={same_user} owner_is_default={same_default} dacl_present={dacl_present} dacl_protected={protected}");
    Ok(())
   }
   let mut fixture=tempfile::tempdir().map_err(|_|anyhow::anyhow!("diagnostic owned temp creation failed"))?;
   fixture.disable_cleanup(true); // retain exact new fixture; hosted runner will dispose environment
   let root=fixture.path().canonicalize().map_err(|_|anyhow::anyhow!("diagnostic temp canonicalization failed"))?;
   ordinary(&root,true).map_err(|_|anyhow::anyhow!("diagnostic temp type failed"))?;
   local_ntfs(&root).map_err(|_|anyhow::anyhow!("diagnostic local NTFS unavailable"))?;
   emit("ordinary_temp_root",observe(&root,true,user.sid,default_owner))?;
   let plain=root.join("plain");let ordinary_file=plain.join("plain-file");
   fs::create_dir(&plain).map_err(|_|anyhow::anyhow!("diagnostic new directory failed"))?;
   let plain_leaf=fs::OpenOptions::new().write(true).create_new(true).open(&ordinary_file)
     .map_err(|_|anyhow::anyhow!("diagnostic new file failed"))?;drop(plain_leaf);
   emit("ordinary_directory",observe(&plain,true,user.sid,default_owner))?;
   emit("ordinary_file",observe(&ordinary_file,false,user.sid,default_owner))?;
   println!("OWN_OWNER_DIAGNOSTIC ordinary_file_fingerprint_qualified={}",acl_fingerprint(&ordinary_file).is_ok());
   let private=root.join("explicit-private");
   let private_result=create_private(&private);
   println!("OWN_OWNER_DIAGNOSTIC create_private_qualified={}",private_result.is_ok());
   if fs::symlink_metadata(&private).is_ok(){
    emit("explicit_private_directory",observe(&private,true,user.sid,default_owner))?;
   }
   // No child creation under a rejected private directory; if the production
   // guard says no, respect that result and record only the booleans above.
   if private_result.is_ok(){
    let child=private.join("ordinary-child");
    fs::create_dir(&child).map_err(|_|anyhow::anyhow!("diagnostic new private child failed"))?;
    let leaf=child.join("ordinary-file");
    let created=fs::OpenOptions::new().write(true).create_new(true).open(&leaf)
      .map_err(|_|anyhow::anyhow!("diagnostic new private file failed"))?;drop(created);
    emit("explicit_private_child_directory",observe(&child,true,user.sid,default_owner))?;
    emit("explicit_private_child_file",observe(&leaf,false,user.sid,default_owner))?;
    println!("OWN_OWNER_DIAGNOSTIC private_child_file_fingerprint_qualified={}",acl_fingerprint(&leaf).is_ok());
   }
   // Diagnostic success means collection, not owner qualification; all
   // actual business assertions stay separately unchanged and fail closed.
   Ok(())
  }
