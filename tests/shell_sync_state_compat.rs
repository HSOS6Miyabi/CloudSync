use cloudsync::cloud::{ShellSyncState as S, shell_sync_status};
use std::path::Path;

// External consumer surface: no wildcard; adding variants is a compile-time
// compatibility failure. Preserve the existing function type without invoking Shell.
fn old_exhaustive_consumer(state:S)->i32{
    match state { S::Clear=>0,S::Excluded=>1,S::PermanentError=>2,S::Conflict=>3 }
}
#[test]
fn legacy_shell_sync_state_external_exhaustive_and_signature(){
    let _legacy_signature:fn(&Path,S)=shell_sync_status;
    for (state,code) in [(S::Clear,0),(S::Excluded,1),(S::PermanentError,2),(S::Conflict,3)]{
        assert_eq!(old_exhaustive_consumer(state),code);
        assert_eq!(state as i32,code);
    }
}