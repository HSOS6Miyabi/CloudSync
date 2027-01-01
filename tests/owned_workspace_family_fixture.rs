#![cfg(all(debug_assertions,feature="owned-workspace-family-fixture"))]
use cloudsync::workspaces::Registry;
#[test]
fn legacy_projection_only_actual_native_owned_temp_registry()->anyhow::Result<()>{
    let parent=tempfile::tempdir()?;
    let root=parent.path().join("fixture-root");
    std::fs::create_dir(&root)?;
    let ordinary_state=parent.path().join("must-not-create");
    if let Ok(unowned)=Registry::user(){
        assert!(unowned.register("family-owned-fixture",&root,&ordinary_state,"native",false).is_err());
        assert!(!ordinary_state.exists());
    }
    let fixture=Registry::owned_fixture(&parent)?;
    let state=parent.path().join("state");
    fixture.register("family-owned-fixture",&root,&state,"native",false)?;
    assert!(state.is_dir());
    assert_eq!(fixture.clone().list()?.len(),1);
    let app_owner=tempfile::tempdir()?;
    let app=Registry::owned_fixture_appdata(&app_owner)?;
    let state2=parent.path().join("state2");let root2=parent.path().join("root2");std::fs::create_dir(&root2)?;
    app.register("subprocess-projection",&root2,&state2,"native",false)?;
    assert!(app_owner.path().join("CloudSync/Workspaces/subprocess-projection.json").is_file());
    assert!(Registry::owned_fixture_appdata(&app_owner).is_err());
    Ok(())
}
