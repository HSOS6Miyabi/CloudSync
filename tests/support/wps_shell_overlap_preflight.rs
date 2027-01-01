#[ignore = "needs Cloud Files: CLOUDSYNC_CFAPI_TEST=1"]
#[test]
fn wps_shell_register_overlap_preflight_returns_access_denied_without_crash() -> anyhow::Result<()> {
    use anyhow::ensure;
    use cloudsync::cloud;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    require_cloud_files();
    const E_ACCESSDENIED: i32 = 0x8007_0005_u32 as i32;
    const ROOT_IDENTITY: &[u8] = b"CloudSync.Native\0";

    unsafe extern "C" {
        fn cs_shell_register_with_outcome(
            root: *const u16,
            identity: *const u8,
            len: u32,
            new_scope_registration: i32,
            fallback_safe: *mut i32,
            retry_safe: *mut i32,
        ) -> i32;
        fn cs_connect(
            root: *const u16,
            read: extern "C" fn(
                *mut c_void,
                *const u8,
                u32,
                i64,
                *mut u8,
                u32,
                *const c_void,
            ) -> i32,
            submit: extern "C" fn(extern "C" fn(*mut c_void, i32), *mut c_void),
            progress: *const c_void,
            user: *mut c_void,
            reject_initial: i32,
            wps_scope_capability: i32,
            checkpoint: extern "C" fn(u32),
            out: *mut *mut c_void,
        ) -> i32;
        fn cs_disconnect(ptr: *mut c_void, terminal: i32) -> i32;
    }

    extern "C" fn dummy_read(
        _: *mut c_void,
        _: *const u8,
        _: u32,
        _: i64,
        _: *mut u8,
        _: u32,
        _: *const c_void,
    ) -> i32 {
        E_ACCESSDENIED
    }
    extern "C" fn dummy_submit(done: extern "C" fn(*mut c_void, i32), ctx: *mut c_void) {
        done(ctx, E_ACCESSDENIED);
    }
    extern "C" fn dummy_checkpoint(_: u32) {}

    let to_wide = |p: &Path| -> Vec<u16> {
        p.as_os_str().encode_wide().chain(Some(0)).collect()
    };

    let mock = MockWps::start();
    let mut temp = retained_cloud_status_temp();
    let fixture_family=cloudsync::wps::sync::OwnedWpsFixtureFamily::new(&temp).unwrap();
    let (parent_root, _) = upload_root(&temp);
    let nested = parent_root.join("nested");
    let sibling = temp.path().join("workspace2");
    fs::create_dir_all(&nested)?;
    fs::create_dir_all(&sibling)?;

    let mut sync = open_upload(&temp,&fixture_family, &mock, true);
    let _cleanup_parent = Cleanup {
        root: parent_root.clone(),
    };
    ensure!(cloud::owned_root(&parent_root)?, "parent root not owned");
    ensure!(
        cloud::explorer_registered(&parent_root)?,
        "parent root not shell-registered"
    );

    // 1. Overlapping child must be blocked by preflight with E_ACCESSDENIED
    //    instead of entering Windows Register() and hitting std::terminate()
    //    (0xC0000409) during ScopeExit rollback.
    let nested_w = to_wide(&nested);
    let (mut fallback_v1, mut retry_v1) = (-1, -1);
    let hr_v1 = unsafe {
        cs_shell_register_with_outcome(
            nested_w.as_ptr(),
            ROOT_IDENTITY.as_ptr(),
            ROOT_IDENTITY.len() as u32,
            1,
            &mut fallback_v1,
            &mut retry_v1,
        )
    };
    ensure!(
        hr_v1 == E_ACCESSDENIED && fallback_v1 == 1 && retry_v1 == 0,
        "overlap V1 preflight mismatch: hr=0x{hr_v1:08x} fallback={fallback_v1} retry={retry_v1}"
    );
    ensure!(
        !cloud::explorer_registered(&nested)?,
        "nested child left a stray SyncRootManager key"
    );

    // 2. Explicit V2 must fail closed with fallback_safe=0 on overlap.
    let (mut fallback_v2, mut retry_v2) = (-1, -1);
    let hr_v2 = unsafe {
        cs_shell_register_with_outcome(
            nested_w.as_ptr(),
            ROOT_IDENTITY.as_ptr(),
            ROOT_IDENTITY.len() as u32,
            2,
            &mut fallback_v2,
            &mut retry_v2,
        )
    };
    ensure!(
        hr_v2 == E_ACCESSDENIED && fallback_v2 == 0 && retry_v2 == 0,
        "overlap V2 preflight mismatch: hr=0x{hr_v2:08x} fallback={fallback_v2} retry={retry_v2}"
    );

    // 3. Prefix-similar non-overlapping sibling (`workspace2` vs `workspace`)
    //    must register cleanly and unregister without leaving state behind.
    let sibling_w = to_wide(&sibling);
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let sib_hr = unsafe {
        cs_connect(
            sibling_w.as_ptr(),
            dummy_read,
            dummy_submit,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            1,
            dummy_checkpoint,
            &mut ptr,
        )
    };
    let sib_registered = cloud::explorer_registered(&sibling).unwrap_or(false);
    let sib_owned = cloud::owned_root(&sibling).unwrap_or(false);
    if !ptr.is_null() {
        let _ = unsafe { cs_disconnect(ptr, 1) };
    }
    if sib_owned {
        let _ = cloud::unregister(&sibling);
    }
    ensure!(
        sib_hr == 0 && sib_registered,
        "non-overlapping prefix sibling failed to register: hr=0x{sib_hr:08x} registered={sib_registered}"
    );
    ensure!(
        !cloud::owned_root(&sibling)? && !cloud::explorer_registered(&sibling)?,
        "sibling cleanup left registration behind"
    );

    // 4. Elevated ACL repair helper must fail closed when non-elevated and
    //    reject well-known/system SIDs without triggering UAC.
    ensure!(
        cloud::repair_sync_root_acl(&parent_root, "S-1-5-18").is_err(),
        "repair_sync_root_acl accepted system SID while non-elevated"
    );
    ensure!(
        cloud::repair_sync_root_acl(&parent_root, "S-1-5-21-1-2-3-1001").is_err(),
        "repair_sync_root_acl succeeded while non-elevated"
    );

    sync.detach()?;
    drop(sync);
    ensure!(
        !cloud::owned_root(&parent_root)? && !cloud::explorer_registered(&parent_root)?,
        "parent detach left registration behind"
    );
    temp.disable_cleanup(false);
    eprintln!("WPS_SHELL_OVERLAP_PREFLIGHT_OK");
    Ok(())
}
