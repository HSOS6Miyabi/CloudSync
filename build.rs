fn main(){
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref()==Ok("windows"){
        let mut build=cc::Build::new();
        build.cpp(true).file("native/cloud.cpp").file("native/shell.cpp").file("native/signature.cpp")
            .flag_if_supported("/std:c++20").flag_if_supported("/we4129").flag_if_supported("/EHsc");
        let compiler=build.get_compiler();
        for (key,value) in compiler.env(){
            if key.to_string_lossy().eq_ignore_ascii_case("INCLUDE"){
                for dir in std::env::split_paths(value){
                    if let Some(parent)=dir.parent(){
                        let cpp=parent.join("cppwinrt");
                        if cpp.join("winrt/Windows.Storage.Provider.h").is_file(){build.include(cpp);}
                    }
                }
            }
        }
        if let (Some(sdk),Some(version))=(std::env::var_os("WindowsSdkDir"),std::env::var_os("WindowsSDKVersion")){
            build.include(std::path::PathBuf::from(sdk).join("Include").join(version).join("cppwinrt"));
        }
        if std::env::var_os("CARGO_FEATURE_RESIDENT_PREVIEW_WORKER").is_some(){
            build.file("native/resident_renderer_supervisor.cpp");
            for library in ["Shcore","WindowsCodecs","Ole32","Gdi32","Uuid","Mfplat","Mfreadwrite","Mfuuid"]{
                println!("cargo:rustc-link-lib={library}");
            }
            println!("cargo:rerun-if-changed=native/resident_renderer_supervisor.cpp");
            println!("cargo:rerun-if-changed=native/resident_job_accounting_fence.h");
            println!("cargo:rerun-if-changed=native/resident-renderer-candidate-pdf-mp4-r5.cpp");
        }
        if std::env::var_os("CARGO_FEATURE_OWNED_WPS_RECYCLE_FIXTURE").is_some(){
            build.file("native/wps_shell_recycle_leaf_candidate.cpp");
            for library in ["Shell32","Ole32","Uuid"]{
                println!("cargo:rustc-link-lib={library}");
            }
            println!("cargo:rerun-if-changed=native/wps_shell_recycle_leaf_candidate.cpp");
            println!("cargo:rerun-if-changed=native/wps_shell_restore_owned_fixture.h");
        }
        build.compile("cloudsync_cf");
        // Native TaskDialogIndirect requires the Common Controls v6 manifest to be embedded.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref()==Ok("msvc"){
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        }
        println!("cargo:rustc-link-lib=windowsapp");
        println!("cargo:rustc-link-lib=CldApi");
        println!("cargo:rustc-link-lib=Advapi32");
        println!("cargo:rustc-link-lib=Wintrust");
        println!("cargo:rustc-link-lib=Crypt32");
        println!("cargo:rustc-link-lib=Bcrypt");
    }
    println!("cargo:rerun-if-changed=native/joint_registration.h");
    println!("cargo:rerun-if-changed=native/joint_readback_shape.h");
    println!("cargo:rerun-if-changed=native/cloud.cpp");
    println!("cargo:rerun-if-changed=native/workspace_retirement_idle.h");
    println!("cargo:rerun-if-changed=native/hydration_admission.h");
    println!("cargo:rerun-if-changed=native/shell.cpp");
    println!("cargo:rerun-if-changed=native/shell_search_scope.inc");
    println!("cargo:rerun-if-changed=native/search_scope_readiness.h");
    println!("cargo:rerun-if-changed=windows/modern_dialog.h");
    println!("cargo:rerun-if-changed=native/shell_selection_scope.inc");
    println!("cargo:rerun-if-changed=native/shell_processor_glyph_map.inc");
    println!("cargo:rerun-if-changed=native/signature.cpp");
    println!("cargo:rerun-if-changed=native/shell_joint_v3_production.inc");
    println!("cargo:rerun-if-changed=native/cloud_joint_v3_production.inc");
}
