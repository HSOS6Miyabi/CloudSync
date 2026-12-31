use std::path::{Path, PathBuf};
use std::time::SystemTime;

fn latest_mtime(paths: &[&str]) -> Option<SystemTime> {
    let mut latest = None;
    for p in paths {
        let m = std::fs::metadata(p).ok()?.modified().ok()?;
        latest = Some(match latest {
            None => m,
            Some(cur) if m > cur => m,
            Some(cur) => cur,
        });
    }
    latest
}

fn archive_up_to_date(out_dir: &Path, lib_name: &str, inputs: &[&str]) -> bool {
    let archive = out_dir.join(format!("{lib_name}.lib"));
    let alt_archive = out_dir.join(format!("lib{lib_name}.a"));
    let built = std::fs::metadata(&archive)
        .or_else(|_| std::fs::metadata(&alt_archive))
        .ok()
        .and_then(|m| m.modified().ok());
    let Some(built_mtime) = built else {
        return false;
    };
    let Some(newest_input) = latest_mtime(inputs) else {
        return false;
    };
    built_mtime >= newest_input
}

fn base_build() -> cc::Build {
    let mut build = cc::Build::new();
    build
        .cpp(true)
        .flag_if_supported("/std:c++20")
        .flag_if_supported("/we4129")
        .flag_if_supported("/EHsc");
    let compiler = build.get_compiler();
    for (key, value) in compiler.get_envs() {
        if key.to_string_lossy().eq_ignore_ascii_case("INCLUDE") {
            for dir in std::env::split_paths(value) {
                if let Some(parent) = dir.parent() {
                    let cpp = parent.join("cppwinrt");
                    if cpp.join("winrt/Windows.Storage.Provider.h").is_file() {
                        build.include(cpp);
                    }
                }
            }
        }
    }
    if let (Some(sdk), Some(version)) = (
        std::env::var_os("WindowsSdkDir"),
        std::env::var_os("WindowsSDKVersion"),
    ) {
        build.include(PathBuf::from(sdk).join("Include").join(version).join("cppwinrt"));
    }
    build
}

fn compile_cached(out_dir: &Path, lib_name: &str, sources: &[&str], deps: &[&str]) {
    let mut all_inputs = Vec::with_capacity(sources.len() + deps.len() + 1);
    all_inputs.extend_from_slice(sources);
    all_inputs.extend_from_slice(deps);
    all_inputs.push("build.rs");
    for input in &all_inputs {
        println!("cargo:rerun-if-changed={input}");
    }
    if archive_up_to_date(out_dir, lib_name, &all_inputs) {
        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static={lib_name}");
        return;
    }
    let mut build = base_build();
    for src in sources {
        build.file(src);
    }
    build.compile(lib_name);
}

fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR set by Cargo"));

        compile_cached(
            &out_dir,
            "cloudsync_cf_cloud",
            &["native/cloud.cpp"],
            &[
                "native/joint_registration.h",
                "native/joint_readback_shape.h",
                "native/workspace_retirement_idle.h",
                "native/hydration_admission.h",
                "native/cloud_joint_v3_production.inc",
                "native/search_scope_readiness.h",
            ],
        );

        compile_cached(
            &out_dir,
            "cloudsync_cf_shell",
            &["native/shell.cpp"],
            &[
                "native/joint_registration.h",
                "native/joint_readback_shape.h",
                "native/workspace_retirement_idle.h",
                "native/shell_search_scope.inc",
                "native/search_scope_readiness.h",
                "native/shell_selection_scope.inc",
                "native/shell_processor_glyph_map.inc",
                "native/shell_joint_v3_production.inc",
                "windows/modern_dialog.h",
            ],
        );

        compile_cached(
            &out_dir,
            "cloudsync_cf_sig",
            &["native/signature.cpp"],
            &[],
        );

        if std::env::var_os("CARGO_FEATURE_RESIDENT_PREVIEW_WORKER").is_some() {
            compile_cached(
                &out_dir,
                "cloudsync_cf_preview",
                &["native/resident_renderer_supervisor.cpp"],
                &[
                    "native/resident_job_accounting_fence.h",
                    "native/resident-renderer-candidate-pdf-mp4-r5.cpp",
                ],
            );
            for library in [
                "Shcore",
                "WindowsCodecs",
                "Ole32",
                "Gdi32",
                "Uuid",
                "Mfplat",
                "Mfreadwrite",
                "Mfuuid",
            ] {
                println!("cargo:rustc-link-lib={library}");
            }
        }

        if std::env::var_os("CARGO_FEATURE_OWNED_WPS_RECYCLE_FIXTURE").is_some() {
            compile_cached(
                &out_dir,
                "cloudsync_cf_recycle_fixture",
                &["native/wps_shell_recycle_leaf_candidate.cpp"],
                &["native/wps_shell_restore_owned_fixture.h"],
            );
            for library in ["Shell32", "Ole32", "Uuid"] {
                println!("cargo:rustc-link-lib={library}");
            }
        }

        // Native TaskDialogIndirect requires the Common Controls v6 manifest to be embedded.
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        }
        println!("cargo:rustc-link-lib=windowsapp");
        println!("cargo:rustc-link-lib=CldApi");
        println!("cargo:rustc-link-lib=Advapi32");
        println!("cargo:rustc-link-lib=Wintrust");
        println!("cargo:rustc-link-lib=Crypt32");
        println!("cargo:rustc-link-lib=Bcrypt");
    }
}
