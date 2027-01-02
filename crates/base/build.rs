use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
mod native_archive_cache;

fn framed(h:&mut blake3::Hasher,bytes:&[u8]){
    h.update(&(bytes.len() as u64).to_le_bytes());
    h.update(bytes);
}
fn framed_os(h:&mut blake3::Hasher,value:&OsStr){framed(h,value.as_encoded_bytes());}
fn archive_path(out_dir:&Path,lib_name:&str)->Option<PathBuf>{
    let msvc=out_dir.join(format!("{lib_name}.lib"));
    let unix=out_dir.join(format!("lib{lib_name}.a"));
    [msvc,unix].into_iter().find(|path|path.is_file())
}
fn native_stamp(out_dir:&Path,lib_name:&str)->PathBuf{
    out_dir.join(format!("{lib_name}.native-source-v1"))
}
fn cargo_profile_dir(out_dir: &Path) -> Option<PathBuf> {
    out_dir
        .ancestors()
        .find(|p| p.file_name() == Some(OsStr::new("build")))
        .and_then(Path::parent)
        .map(Path::to_path_buf)
}
fn component_eq(a: std::path::Component<'_>, b: std::path::Component<'_>) -> bool {
    #[cfg(windows)]
    {
        use std::path::Component;
        match (a, b) {
            (Component::RootDir, Component::RootDir) => true,
            (Component::CurDir, Component::CurDir) => true,
            (Component::ParentDir, Component::ParentDir) => true,
            (Component::Normal(x), Component::Normal(y)) => {
                x.to_string_lossy().eq_ignore_ascii_case(&y.to_string_lossy())
            }
            (Component::Prefix(x), Component::Prefix(y)) => x
                .as_os_str()
                .to_string_lossy()
                .eq_ignore_ascii_case(&y.as_os_str().to_string_lossy()),
            _ => false,
        }
    }
    #[cfg(not(windows))]
    {
        a == b
    }
}
fn path_within(candidate: &Path, root: &Path) -> bool {
    use std::path::Component;
    let r: Vec<_> = root.components().filter(|c| !matches!(c, Component::CurDir)).collect();
    let c: Vec<_> = candidate.components().filter(|c| !matches!(c, Component::CurDir)).collect();
    if r.is_empty() || c.len() < r.len() || c.iter().any(|x| matches!(x, Component::ParentDir)) {
        return false;
    }
    r.iter().zip(c.iter()).all(|(a, b)| component_eq(*a, *b))
}
fn framed_path_env(h: &mut blake3::Hasher, value: &OsStr, profile_dir: Option<&Path>) {
    let Some(profile_dir) = profile_dir else {
        framed_os(h, value);
        return;
    };
    framed(h, b"path-entries");
    for entry in std::env::split_paths(value) {
        // Cargo prepends `<target-dir>/<profile>` and appends build-dep `out`
        // dirs to PATH for runtime DLL lookup of build scripts. Those per-
        // target-dir entries never supply MSVC/SDK compiler binaries or codegen
        // inputs, and hashing them defeats cross-target-dir cache reuse.
        if path_within(&entry, profile_dir) {
            continue;
        }
        framed_os(h, entry.as_os_str());
    }
}
fn is_toolchain_env_key(name: &OsStr) -> bool {
    let key = name.to_string_lossy();
    let upper = key.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "PATH"
            | "PATHEXT"
            | "INCLUDE"
            | "EXTERNAL_INCLUDE"
            | "LIB"
            | "LIBPATH"
            | "CL"
            | "_CL_"
            | "LINK"
            | "_LINK_"
            | "ARFLAGS"
            | "CFLAGS"
            | "CXXFLAGS"
            | "CPPFLAGS"
            | "LDFLAGS"
            | "CC"
            | "CXX"
            | "AR"
            | "RC"
            | "MT"
            | "ML"
            | "ML64"
            | "CPATH"
            | "C_INCLUDE_PATH"
            | "CPLUS_INCLUDE_PATH"
            | "OBJC_INCLUDE_PATH"
            | "LIBRARY_PATH"
            | "SOURCE_DATE_EPOCH"
            | "ZERO_AR_DATE"
            | "VCINSTALLDIR"
            | "VCTOOLSINSTALLDIR"
            | "VCTOOLSVERSION"
            | "VCTOOLSREDISTDIR"
            | "VISUALSTUDIOVERSION"
            | "VSINSTALLDIR"
            | "WINDOWSSDKDIR"
            | "WINDOWSSDKVERSION"
            | "WINDOWSSDKBINPATH"
            | "WINDOWSSDKVERBINPATH"
            | "WINDOWSLIBPATH"
            | "UNIVERSALCRTSDKDIR"
            | "UCRTVERSION"
            | "EXTENSIONSDKDIR"
            | "NETFXSDKDIR"
            | "FRAMEWORKDIR"
            | "FRAMEWORKVERSION"
            | "PLATFORM"
            | "PREFERREDTOOLARCHITECTURE"
            | "TARGET"
            | "HOST"
            | "OPT_LEVEL"
            | "DEBUG"
            | "PROFILE"
            | "CARGO_CFG_TARGET_ARCH"
            | "CARGO_CFG_TARGET_OS"
            | "CARGO_CFG_TARGET_ENV"
            | "CARGO_CFG_TARGET_FEATURE"
            | "CARGO_ENCODED_RUSTFLAGS"
            | "CRATE_CC_NO_DEFAULTS"
            | "SDKROOT"
            | "MACOSX_DEPLOYMENT_TARGET"
            | "IPHONEOS_DEPLOYMENT_TARGET"
            | "SYSROOT"
    ) || [
        "CFLAGS_",
        "CXXFLAGS_",
        "CPPFLAGS_",
        "ARFLAGS_",
        "CC_",
        "CXX_",
        "AR_",
        "HOST_CC",
        "HOST_CXX",
        "HOST_AR",
        "HOST_CFLAGS",
        "HOST_CXXFLAGS",
        "HOST_CPPFLAGS",
        "HOST_ARFLAGS",
        "TARGET_CC",
        "TARGET_CXX",
        "TARGET_AR",
        "TARGET_CFLAGS",
        "TARGET_CXXFLAGS",
        "TARGET_CPPFLAGS",
        "TARGET_ARFLAGS",
        "VSCMD_",
        "VCTOOLS",
        "WINDOWSSDK",
        "MSVC_",
        "CLANG_",
        "GCC_",
        "CARGO_FEATURE_",
    ]
    .iter()
    .any(|prefix| upper.starts_with(prefix))
}
/// Cargo can share build-dir with another checkout; timestamps alone are
/// not proof that an archive was produced from this source. Bind the exact
/// declared inputs and effective compiler/archiver command environments.
/// Do not include unrelated process environment, and never log its values.
fn native_input_key(build:&cc::Build,out_dir:&Path,lib_name:&str,inputs:&[&str])->Option<String>{
    let mut h=blake3::Hasher::new();
    framed(&mut h,b"CloudSync.native-source.v1");
    framed(&mut h,lib_name.as_bytes());
    // Bind the actual checkout because native debug/source paths are part
    // of the artifact contract. No trusting even a newer foreign archive.
    framed_os(&mut h,std::env::current_dir().ok()?.as_os_str());
    for input in inputs{
        framed(&mut h,input.as_bytes());
        framed(&mut h,&std::fs::read(input).ok()?);
    }
    for key in ["TARGET","HOST","OPT_LEVEL","DEBUG","PROFILE","CARGO_CFG_TARGET_ARCH",
                "CARGO_CFG_TARGET_ENV","CARGO_CFG_TARGET_FEATURE","CARGO_ENCODED_RUSTFLAGS",
                "WindowsSdkDir","WindowsSDKVersion","VCToolsInstallDir","VCToolsVersion",
                "INCLUDE","LIB","LIBPATH","CL","_CL_","CPPFLAGS","CFLAGS","CXXFLAGS","ARFLAGS","CC","CXX","AR"] {
        framed(&mut h,key.as_bytes());
        match std::env::var_os(key){
            Some(value)=>{framed(&mut h,b"some");framed_os(&mut h,&value);}
            None=>framed(&mut h,b"none"),
        }
    }
    let compiler=build.try_get_compiler().ok()?;
    let compiler_cmd=compiler.to_command();
    let archive_cmd=build.try_get_archiver().ok()?;
    let profile_dir = cargo_profile_dir(out_dir);
    for command in [&compiler_cmd,&archive_cmd]{
        let strip_profile = profile_dir
            .as_deref()
            .filter(|dir| !path_within(Path::new(command.get_program()), dir));
        framed_os(&mut h,command.get_program());
        for arg in command.get_args(){framed_os(&mut h,arg);}
        framed(&mut h,b"command-env");
        // cc >= 1.2 applies a full EnvSnapshot of the process environment onto
        // every Command (including OUT_DIR, CARGO_MAKEFLAGS, CARGO_TARGET_DIR,
        // and unrelated session variables). Hash only toolchain/SDK/codegen
        // environment entries in deterministic canonical order.
        let mut relevant: BTreeMap<String, Option<OsString>> = BTreeMap::new();
        for (name,value) in command.get_envs(){
            if !is_toolchain_env_key(name) { continue; }
            let canon = if cfg!(windows) {
                name.to_string_lossy().to_ascii_uppercase()
            } else {
                name.to_string_lossy().into_owned()
            };
            relevant.insert(canon, value.map(OsStr::to_os_string));
        }
        for (name,value) in relevant{
            framed(&mut h,name.as_bytes());
            match value{
                Some(v) if name.eq_ignore_ascii_case("PATH") => {
                    framed(&mut h,b"some");
                    framed_path_env(&mut h,&v,strip_profile);
                }
                Some(v)=>{framed(&mut h,b"some");framed_os(&mut h,&v);}
                None=>framed(&mut h,b"none"),
            }
        }
        // A tool may be replaced in-place between SDK/compiler updates.
        // Include the real path metadata when available, in addition to
        // effective PATH/INCLUDE/LIB and command arguments.
        if let Ok(meta)=std::fs::metadata(command.get_program()){
            framed(&mut h,&meta.len().to_le_bytes());
            if let Ok(modified)=meta.modified(){
                if let Ok(time)=modified.duration_since(std::time::UNIX_EPOCH){
                    framed(&mut h,&time.as_nanos().to_le_bytes());
                }
            }
        }
    }
    Some(h.finalize().to_hex().to_string())
}
fn archive_digest(out_dir:&Path,lib_name:&str)->Option<String>{
    let archive=archive_path(out_dir,lib_name)?;
    let mut input=std::fs::File::open(archive).ok()?;
    let mut hash=blake3::Hasher::new();
    std::io::copy(&mut input,&mut hash).ok()?;
    Some(hash.finalize().to_hex().to_string())
}
fn archive_up_to_date(out_dir:&Path,lib_name:&str,key:&str)->bool{
    let stamp=native_stamp(out_dir,lib_name);
    let Ok(text)=std::fs::read_to_string(stamp) else{return false};
    let mut fields=text.split_whitespace();
    // Rehash the actual cached archive once on admission: a shared-cache
    // replacement cannot borrow another archive's valid content receipt.
    match (fields.next(),fields.next(),fields.next()){
        (Some(input),Some(expected),None) if input==key=>
            archive_digest(out_dir,lib_name).as_deref()==Some(expected),
        _=>false,
    }
}
fn write_native_stamp(out_dir:&Path,lib_name:&str,key:&str)->Option<String>{
    let digest=archive_digest(out_dir,lib_name)?;
    // Written only after successful compilation. A missing or torn receipt
    // causes a safe rebuild next time, never reuse by mtime.
    std::fs::write(native_stamp(out_dir,lib_name),format!("{key} {digest}\n")).ok()?;
    Some(digest)
}
/// Optional trusted native cache. Bare legacy archives are not receipts.
fn shared_archive(lib_name:&str,key:&str)->Option<PathBuf>{
    std::env::var_os("CLOUDSYNC_NATIVE_CACHE").map(|dir|PathBuf::from(dir).join(format!("{lib_name}-{key}.archive-v2")))
}
fn base_build() -> cc::Build {
    let mut build = cc::Build::new();
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86_64") {
        let msvc = build.get_compiler().is_like_msvc();
        build.flag(if msvc { "/arch:AVX2" } else { "-mavx2" });
    }
    build
        .cpp(true)
        .flag_if_supported("/std:c++20")
        // Sources are UTF-8 without a BOM. Otherwise cl decodes their wide
        // literals with the build machine's ANSI code page.
        .flag_if_supported("/utf-8")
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

fn archive_output_path(build: &cc::Build, out_dir: &Path, lib_name: &str) -> PathBuf {
    if build.try_get_compiler().map(|c| c.is_like_msvc()).unwrap_or(true) {
        out_dir.join(format!("{lib_name}.lib"))
    } else {
        out_dir.join(format!("lib{lib_name}.a"))
    }
}

fn compile_cached(out_dir: &Path, lib_name: &str, sources: &[&str], deps: &[&str]) {
    let mut all_inputs = Vec::with_capacity(sources.len() + deps.len() + 2);
    all_inputs.extend_from_slice(sources);
    all_inputs.extend_from_slice(deps);
    all_inputs.push("build.rs");
    all_inputs.push("native_archive_cache.rs");
    for input in &all_inputs {
        println!("cargo:rerun-if-changed={input}");
    }
    let mut build = base_build();
    for src in sources {
        build.file(src);
    }
    let key=native_input_key(&build,out_dir,lib_name,&all_inputs);
    let shared=key.as_deref().and_then(|key|shared_archive(lib_name,key));
    let mut ready=key.as_deref().is_some_and(|key|archive_up_to_date(out_dir,lib_name,key));
    if !ready {
        if let (Some(key),Some(shared))=(key.as_deref(),shared.as_deref()){
            let dest=archive_output_path(&build,out_dir,lib_name);
            match native_archive_cache::restore(shared,&dest,key){
                Ok(digest)=>{
                    // Preserve the producer's verified receipt, never self-stamp
                    // the contents of an unqualified shared file.
                    ready=std::fs::write(native_stamp(out_dir,lib_name),format!("{key} {digest}\n")).is_ok()
                        &&archive_up_to_date(out_dir,lib_name,key);
                }
                Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{}
                Err(e)=>{
                    println!("cargo:warning=native archive cache refused {lib_name} ({e}); rebuilding locally");
                }
            }
        }
    }
    if ready {
        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static={lib_name}");
        return;
    }
    build.compile(lib_name);
    if let Some(key)=key.as_deref(){
        // A concurrent source edit between the prehash and compiling is a
        // different native build, not a valid cache result. Independently
        // fence the inputs after compilation before publishing its receipt.
        assert_eq!(native_input_key(&build,out_dir,lib_name,&all_inputs).as_deref(),Some(key),
            "native inputs changed during compilation of {lib_name}; rerun the build");
        if let Some(digest)=write_native_stamp(out_dir,lib_name,key){
            if let (Some(shared),Some(archive))=(shared,archive_path(out_dir,lib_name)){
                // A finished one-file artifact+receipt is published without
                // replacing an incumbent. An unavailable cache is just a miss.
                if let Err(e)=native_archive_cache::publish(&shared,&archive,key,&digest){
                    println!("cargo:warning=native archive cache publish refused for {lib_name} ({e}); incumbent preserved");
                }
            }
        }
    }
}

fn native_blake3() {
    let mut build = cc::Build::new();
    build.file("../../native/cloudsync_blake3.c");
    // Keep upstream C distinct from the Rust crate's assembly. On ARM64 the
    // crate also exports the portable compressor for its own NEON C code.
    for symbol in ["blake3_hash_many_avx2", "blake3_hash_many_sse41",
                   "blake3_compress_in_place_sse41", "blake3_compress_xof_sse41",
                   "blake3_hash_many_neon", "blake3_compress_in_place_portable"] {
        build.define(symbol, Some(format!("cs_{symbol}").as_str()));
    }
    let msvc = build.get_compiler().is_like_msvc();
    if msvc { build.flag("/std:c11"); }
    match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("x86_64") => {
            build.flag(if msvc { "/arch:AVX2" } else { "-mavx2" });
            build.files(["../../native/blake3/blake3_avx2.c", "../../native/blake3/blake3_sse41.c"]);
        }
        Ok("aarch64") => {
            build.files(["../../native/blake3/blake3_neon.c", "../../native/blake3/blake3_portable.c"]);
        }
        _ => { build.file("../../native/blake3/blake3_portable.c"); }
    }
    println!("cargo:rerun-if-changed=../../native/cloudsync_blake3.c");
    println!("cargo:rerun-if-changed=../../native/blake3");
    build.compile("cloudsync_blake3");
}

fn main() {
    println!("cargo:rerun-if-env-changed=CLOUDSYNC_NATIVE_CACHE");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        let out_dir = PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR set by Cargo"));

        compile_cached(
            &out_dir,
            "cloudsync_cf_cloud",
            &["../../native/cloud.cpp"],
            &[
                "../../native/joint_registration.h",
                "../../native/joint_readback_shape.h",
                "../../native/workspace_retirement_idle.h",
                "../../native/hydration_admission.h",
                "../../native/shell_hydration_folder_meter.h",
                "../../native/cloud_joint_v3_production.inc",
                "../../native/search_scope_readiness.h",
            ],
        );

        compile_cached(
            &out_dir,
            "cloudsync_cf_shell",
            &["../../native/shell.cpp"],
            &[
                "../../native/joint_registration.h",
                "../../native/joint_readback_shape.h",
                "../../native/workspace_retirement_idle.h",
                "../../native/shell_progress_notify.h",
                "../../native/shell_search_scope.inc",
                "../../native/search_scope_readiness.h",
                "../../native/shell_selection_scope.inc",
                "../../native/cloudsync_blake3.h",
                "../../native/blake3/blake3.h",
                "../../native/shell_processor_glyph_map.inc",
                "../../native/shell_joint_v3_production.inc",
                "../../windows/modern_dialog.h",
            ],
        );

        compile_cached(
            &out_dir,
            "cloudsync_cf_sig",
            &["../../native/signature.cpp"],
            &["../../native/cloudsync_blake3.h", "../../native/blake3/blake3.h"],
        );
        native_blake3();

        if std::env::var_os("CARGO_FEATURE_RESIDENT_PREVIEW_WORKER").is_some() {
            compile_cached(
                &out_dir,
                "cloudsync_cf_preview",
                &["../../native/resident_renderer_supervisor.cpp"],
                &[
                    "../../native/resident_job_accounting_fence.h",
                    "../../native/resident-renderer-candidate-pdf-mp4-r5.cpp",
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

        compile_cached(
            &out_dir,
            "cloudsync_os_recycle_lookup",
            &["../../native/os_recycle_lookup.cpp"],
            &["../../native/shell_recycle_identity.h","../../native/cloudsync_blake3.h","../../native/blake3/blake3.h"],
        );
        for library in ["Shell32", "Ole32", "Uuid", "Propsys"] {
            println!("cargo:rustc-link-lib={library}");
        }

        if std::env::var_os("CARGO_FEATURE_OWNED_WPS_RECYCLE_FIXTURE").is_some() {
            compile_cached(
                &out_dir,
                "cloudsync_cf_recycle_fixture",
                &["../../native/wps_shell_recycle_leaf_candidate.cpp"],
                &["../../native/wps_shell_restore_owned_fixture.h","../../native/shell_restore_sink.h","../../native/shell_recycle_identity.h"],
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
