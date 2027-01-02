#[path = "../native_archive_cache.rs"]
mod native_archive_cache;

#[cfg(all(windows, target_arch = "x86_64", target_env = "msvc"))]
mod real_two_output_qualification {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::fs;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const CACHED_LIBS: &[(&str, &str)] = &[
        ("cloudsync_cf_cloud", "cloud.o"),
        ("cloudsync_cf_shell", "shell.o"),
        ("cloudsync_cf_sig", "signature.o"),
        ("cloudsync_os_recycle_lookup", "os_recycle_lookup.o"),
    ];
    const RECEIPT_MAGIC: &[u8; 8] = b"CSNATV2\0";
    const RECEIPT_HEADER_LEN: usize = 8 + 64 + 8 + 64;

    fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
        fs::create_dir_all(dst)?;
        for entry in fs::read_dir(src)? {
            let entry = entry?;
            let ty = entry.file_type()?;
            let dst_path = dst.join(entry.file_name());
            if ty.is_dir() {
                copy_dir_recursive(&entry.path(), &dst_path)?;
            } else if ty.is_file() {
                fs::copy(entry.path(), dst_path)?;
            }
        }
        Ok(())
    }

    fn find_build_script_exe() -> PathBuf {
        let exe = std::env::current_exe().expect("resolve current test exe");
        let build_root = exe
            .ancestors()
            .find_map(|anc| {
                if anc.file_name().and_then(|n| n.to_str()) == Some("build") {
                    return Some(anc.to_path_buf());
                }
                if anc.file_name().and_then(|n| n.to_str()) == Some("deps") {
                    let candidate = anc.parent()?.join("build");
                    if candidate.is_dir() {
                        return Some(candidate);
                    }
                }
                None
            })
            .expect("locate Cargo build directory from test executable path");

        let mut candidates = Vec::new();
        for entry in fs::read_dir(&build_root).expect("read Cargo build dir") {
            let entry = entry.expect("build dir entry");
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name == "cloudsync-base" {
                for sub in fs::read_dir(entry.path()).expect("read build/cloudsync-base") {
                    let sub = sub.expect("sub entry");
                    for bin in [
                        sub.path().join("out").join("build_script_build.exe"),
                        sub.path().join("out").join("build-script-build.exe"),
                        sub.path().join("build_script_build.exe"),
                        sub.path().join("build-script-build.exe"),
                    ] {
                        if bin.is_file() {
                            candidates.push(bin);
                        }
                    }
                }
            } else if name.starts_with("cloudsync-base-") {
                for bin in [
                    entry.path().join("build-script-build.exe"),
                    entry.path().join("build_script_build.exe"),
                ] {
                    if bin.is_file() {
                        candidates.push(bin);
                    }
                }
            }
        }
        candidates.sort_by_key(|p| {
            fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
        });
        candidates
            .pop()
            .expect("compiled cloudsync-base build_script_build.exe must exist")
    }

    fn stage_isolated_workspace(root: &Path) -> io::Result<PathBuf> {
        let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let repo_root = crate_dir
            .parent()
            .and_then(Path::parent)
            .expect("repo root two levels above crates/base");

        let dst_crate = root.join("crates").join("base");
        fs::create_dir_all(&dst_crate)?;
        fs::copy(crate_dir.join("build.rs"), dst_crate.join("build.rs"))?;
        fs::copy(
            crate_dir.join("native_archive_cache.rs"),
            dst_crate.join("native_archive_cache.rs"),
        )?;

        copy_dir_recursive(&repo_root.join("native"), &root.join("native"))?;
        let dst_windows = root.join("windows");
        fs::create_dir_all(&dst_windows)?;
        fs::copy(
            repo_root.join("windows").join("modern_dialog.h"),
            dst_windows.join("modern_dialog.h"),
        )?;
        Ok(dst_crate)
    }

    struct RunSpec<'a> {
        build_script: &'a Path,
        crate_dir: &'a Path,
        target_root: &'a Path,
        run_tag: &'a str,
        cache_dir: &'a Path,
        jobserver_token: &'a str,
        opt_level: &'a str,
        debug: &'a str,
        extra_env: &'a [(&'a str, &'a str)],
    }

    fn prepare_out_dir(target_root: &Path, run_tag: &str) -> (PathBuf, PathBuf) {
        let profile_dir = target_root.join("debug");
        let out_dir = profile_dir
            .join("build")
            .join("cloudsync-base")
            .join(run_tag)
            .join("out");
        fs::create_dir_all(&out_dir).expect("create isolated OUT_DIR");
        (profile_dir, out_dir)
    }

    fn build_command(spec: &RunSpec<'_>) -> (Command, PathBuf) {
        let (profile_dir, out_dir) = prepare_out_dir(spec.target_root, spec.run_tag);
        let fake_dep_out = profile_dir
            .join("build")
            .join("blake3")
            .join(spec.run_tag)
            .join("out");
        fs::create_dir_all(&fake_dep_out).expect("create simulated build-dep out dir");

        let mut path_entries = vec![profile_dir];
        if let Some(existing) = std::env::var_os("PATH") {
            path_entries.extend(std::env::split_paths(&existing));
        }
        path_entries.push(fake_dep_out);
        let joined_path: OsString =
            std::env::join_paths(path_entries).expect("join simulated Cargo PATH");

        let mut cmd = Command::new(spec.build_script);
        cmd.current_dir(spec.crate_dir);
        for clear in [
            "CLOUDSYNC_NATIVE_CACHE",
            "CARGO_FEATURE_RESIDENT_PREVIEW_WORKER",
            "CARGO_FEATURE_OWNED_WPS_RECYCLE_FIXTURE",
            "CXXFLAGS",
            "CFLAGS",
            "CPPFLAGS",
            "CL",
            "_CL_",
            "ARFLAGS",
            "CC",
            "CXX",
            "AR",
            "CARGO_ENCODED_RUSTFLAGS",
        ] {
            cmd.env_remove(clear);
        }
        cmd.env("PATH", joined_path)
            .env("OUT_DIR", &out_dir)
            .env("CLOUDSYNC_NATIVE_CACHE", spec.cache_dir)
            .env("CARGO_MANIFEST_DIR", spec.crate_dir)
            .env("CARGO_MAKEFLAGS", spec.jobserver_token)
            .env("TARGET", "x86_64-pc-windows-msvc")
            .env("HOST", "x86_64-pc-windows-msvc")
            .env("OPT_LEVEL", spec.opt_level)
            .env("DEBUG", spec.debug)
            .env("PROFILE", "debug")
            .env("CARGO_CFG_TARGET_OS", "windows")
            .env("CARGO_CFG_TARGET_ARCH", "x86_64")
            .env("CARGO_CFG_TARGET_ENV", "msvc")
            .env("CARGO_CFG_TARGET_FEATURE", "avx2,fxsr,sse,sse2")
            .env("NUM_JOBS", "4");
        for (k, v) in spec.extra_env {
            cmd.env(k, v);
        }
        (cmd, out_dir)
    }

    fn run_build_script(spec: &RunSpec<'_>) -> (Output, PathBuf) {
        let (mut cmd, out_dir) = build_command(spec);
        let output = cmd.output().expect("execute real cloudsync-base build script");
        assert!(
            output.status.success(),
            "build script failed ({}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        (output, out_dir)
    }

    fn read_stamps(out_dir: &Path) -> BTreeMap<String, (String, String)> {
        let mut map = BTreeMap::new();
        for &(lib, _) in CACHED_LIBS {
            let stamp_path = out_dir.join(format!("{lib}.native-source-v1"));
            let text = fs::read_to_string(&stamp_path)
                .unwrap_or_else(|e| panic!("missing stamp {}: {e}", stamp_path.display()));
            let mut parts = text.split_whitespace();
            let key = parts.next().expect("stamp key").to_string();
            let digest = parts.next().expect("stamp digest").to_string();
            assert!(parts.next().is_none(), "unexpected trailing stamp field");
            let lib_bytes = fs::read(out_dir.join(format!("{lib}.lib")))
                .unwrap_or_else(|e| panic!("missing archive {lib}.lib: {e}"));
            let actual_digest = blake3::hash(&lib_bytes).to_hex().to_string();
            assert_eq!(
                digest, actual_digest,
                "stamp BLAKE3 mismatch for {lib} in {}",
                out_dir.display()
            );
            map.insert(lib.to_string(), (key, digest));
        }
        map
    }

    fn has_object_file(out_dir: &Path, obj_suffix: &str) -> bool {
        fs::read_dir(out_dir)
            .expect("read out_dir")
            .filter_map(Result::ok)
            .any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(obj_suffix)
            })
    }

    fn verify_cache_bundle(cache_dir: &Path, lib: &str, key: &str, expected_digest: &str, expected_lib_bytes: &[u8]) {
        let entry = cache_dir.join(format!("{lib}-{key}.archive-v2"));
        let raw = fs::read(&entry)
            .unwrap_or_else(|e| panic!("missing cache bundle {}: {e}", entry.display()));
        assert!(
            raw.len() > RECEIPT_HEADER_LEN,
            "cache bundle too short: {}",
            entry.display()
        );
        assert_eq!(&raw[0..8], RECEIPT_MAGIC, "bundle magic mismatch");
        assert_eq!(&raw[8..72], key.as_bytes(), "bundle key mismatch");
        let len = u64::from_le_bytes(raw[72..80].try_into().unwrap()) as usize;
        assert_eq!(
            &raw[80..144],
            expected_digest.as_bytes(),
            "bundle digest mismatch"
        );
        assert_eq!(len, expected_lib_bytes.len(), "bundle payload length mismatch");
        assert_eq!(
            raw.len(),
            RECEIPT_HEADER_LEN + len,
            "bundle total size mismatch"
        );
        assert_eq!(
            &raw[RECEIPT_HEADER_LEN..],
            expected_lib_bytes,
            "bundle payload bytes differ from compiled archive"
        );
    }

    fn count_archive_bundles(cache_dir: &Path) -> usize {
        fs::read_dir(cache_dir)
            .expect("read cache_dir")
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .ends_with(".archive-v2")
            })
            .count()
    }

    #[test]
    fn native_cache_real_isolated_two_output_qualification() {
        let build_script = find_build_script_exe();
        let sandbox = tempfile::tempdir().expect("create isolated qualification sandbox");
        let ws_root = sandbox.path().join("workspace");
        let crate_dir = stage_isolated_workspace(&ws_root).expect("stage isolated workspace");
        let cache_dir = sandbox.path().join("private-native-cache");
        assert!(!cache_dir.exists(), "cache dir must start fresh");

        // ------------------------------------------------------------------
        // Phase 1: Cold build -> real cl.exe compiles all 4 libs and writes
        //          complete CSNATV2 receipts + bundles into private cache.
        // ------------------------------------------------------------------
        let target_a = sandbox.path().join("target-out-a");
        let (out_a_proc, out_a) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_a,
            run_tag: "cold-a",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase1-a",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let stdout_a = String::from_utf8_lossy(&out_a_proc.stdout);
        assert!(
            !stdout_a.contains("cargo:warning="),
            "unexpected warning on clean cold build:\n{stdout_a}"
        );
        let stamps_a = read_stamps(&out_a);
        assert_eq!(count_archive_bundles(&cache_dir), CACHED_LIBS.len());
        let mut bytes_a = BTreeMap::new();
        for &(lib, obj) in CACHED_LIBS {
            assert!(
                has_object_file(&out_a, obj),
                "Phase 1 cold build must compile {obj} with cl.exe"
            );
            let lib_bytes = fs::read(out_a.join(format!("{lib}.lib"))).expect("read cold lib");
            let (key, digest) = &stamps_a[lib];
            verify_cache_bundle(&cache_dir, lib, key, digest, &lib_bytes);
            bytes_a.insert(lib.to_string(), lib_bytes);
        }

        // ------------------------------------------------------------------
        // Phase 2: Same-config warm reuse in a SECOND completely fresh output
        //          dir (different target root, different Cargo PATH, different
        //          CARGO_MAKEFLAGS jobserver token) -> hits cache on all 4 libs.
        // ------------------------------------------------------------------
        let target_b = sandbox.path().join("target-out-b");
        let (out_b_proc, out_b) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_b,
            run_tag: "warm-b",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase2-b",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let stdout_b = String::from_utf8_lossy(&out_b_proc.stdout);
        assert!(
            !stdout_b.contains("cargo:warning="),
            "unexpected warning on warm cache hit:\n{stdout_b}"
        );
        let stamps_b = read_stamps(&out_b);
        assert_eq!(stamps_b, stamps_a, "Phase 2 warm stamps must match Phase 1");
        assert_eq!(count_archive_bundles(&cache_dir), CACHED_LIBS.len());
        for &(lib, obj) in CACHED_LIBS {
            assert!(
                !has_object_file(&out_b, obj),
                "Phase 2 warm reuse must NOT invoke cl.exe to create {obj}"
            );
            assert!(
                stdout_b.contains(&format!("cargo:rustc-link-lib=static={lib}")),
                "Phase 2 warm reuse must emit cargo:rustc-link-lib=static={lib}"
            );
            let lib_bytes_b = fs::read(out_b.join(format!("{lib}.lib"))).expect("read warm lib");
            assert_eq!(
                lib_bytes_b, bytes_a[lib],
                "Phase 2 warm archive must be byte-for-byte identical to Phase 1"
            );
        }

        // ------------------------------------------------------------------
        // Phase 3a: Changed compiler flag (CXXFLAGS) -> clean cache MISS.
        // ------------------------------------------------------------------
        let target_c_flag = sandbox.path().join("target-out-c-flag");
        let (out_c_flag_proc, out_c_flag) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_c_flag,
            run_tag: "miss-flag",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase3a",
            opt_level: "0",
            debug: "true",
            extra_env: &[("CXXFLAGS", "/DCLOUDSYNC_QUAL_FLAG_MISS=1")],
        });
        assert!(
            !String::from_utf8_lossy(&out_c_flag_proc.stdout).contains("cargo:warning="),
            "unexpected warning on clean compiler-flag miss"
        );
        let stamps_c_flag = read_stamps(&out_c_flag);
        for &(lib, obj) in CACHED_LIBS {
            assert!(
                has_object_file(&out_c_flag, obj),
                "Phase 3a flag change must miss cache and compile {obj}"
            );
            assert_ne!(
                stamps_c_flag[lib].0, stamps_a[lib].0,
                "Phase 3a flag change must produce a distinct input key for {lib}"
            );
        }
        assert_eq!(count_archive_bundles(&cache_dir), CACHED_LIBS.len() * 2);

        // ------------------------------------------------------------------
        // Phase 3b: Changed toolchain/profile key (OPT_LEVEL=2, DEBUG=false)
        //           -> clean cache MISS.
        // ------------------------------------------------------------------
        let target_c_tc = sandbox.path().join("target-out-c-toolchain");
        let (out_c_tc_proc, out_c_tc) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_c_tc,
            run_tag: "miss-toolchain",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase3b",
            opt_level: "2",
            debug: "false",
            extra_env: &[],
        });
        assert!(
            !String::from_utf8_lossy(&out_c_tc_proc.stdout).contains("cargo:warning="),
            "unexpected warning on clean toolchain-key miss"
        );
        let stamps_c_tc = read_stamps(&out_c_tc);
        for &(lib, obj) in CACHED_LIBS {
            assert!(
                has_object_file(&out_c_tc, obj),
                "Phase 3b toolchain-key change must miss cache and compile {obj}"
            );
            assert_ne!(stamps_c_tc[lib].0, stamps_a[lib].0);
            assert_ne!(stamps_c_tc[lib].0, stamps_c_flag[lib].0);
        }
        assert_eq!(count_archive_bundles(&cache_dir), CACHED_LIBS.len() * 3);

        // ------------------------------------------------------------------
        // Phase 3c: Changed source file (isolated signature.cpp copy only)
        //           -> clean cache MISS for cloudsync_cf_sig, warm HIT for
        //           the 3 untouched libraries; never serves stale artifact.
        // ------------------------------------------------------------------
        let sig_cpp = ws_root.join("native").join("signature.cpp");
        let mut sig_src = fs::read_to_string(&sig_cpp).expect("read staged signature.cpp");
        sig_src.push_str(
            "\nextern \"C\" int cloudsync_qual_source_miss_marker_v2() { return 42; }\n",
        );
        fs::write(&sig_cpp, sig_src).expect("write mutated staged signature.cpp");

        let target_c_src = sandbox.path().join("target-out-c-src");
        let (out_c_src_proc, out_c_src) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_c_src,
            run_tag: "miss-source",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase3c",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        assert!(
            !String::from_utf8_lossy(&out_c_src_proc.stdout).contains("cargo:warning="),
            "unexpected warning on clean source-change miss"
        );
        let stamps_c_src = read_stamps(&out_c_src);
        assert!(
            has_object_file(&out_c_src, "signature.o"),
            "Phase 3c mutated signature.cpp must miss cache and rebuild"
        );
        assert_ne!(
            stamps_c_src["cloudsync_cf_sig"].0, stamps_a["cloudsync_cf_sig"].0,
            "Phase 3c mutated signature.cpp must change input key"
        );
        assert_ne!(
            stamps_c_src["cloudsync_cf_sig"].1, stamps_a["cloudsync_cf_sig"].1,
            "Phase 3c mutated signature.cpp must change archive BLAKE3 digest"
        );
        let sig_bytes_v2 = fs::read(out_c_src.join("cloudsync_cf_sig.lib")).expect("read new sig lib");
        assert!(
            sig_bytes_v2
                .windows(b"cloudsync_qual_source_miss_marker_v2".len())
                .any(|w| w == b"cloudsync_qual_source_miss_marker_v2"),
            "rebuilt archive must contain newly compiled symbol, never stale cached artifact"
        );
        for &(lib, obj) in CACHED_LIBS {
            if lib != "cloudsync_cf_sig" {
                assert!(
                    !has_object_file(&out_c_src, obj),
                    "untouched {lib} must still hit cache during Phase 3c"
                );
                assert_eq!(stamps_c_src[lib], stamps_a[lib]);
            }
        }

        // ------------------------------------------------------------------
        // Phase 4a: Corrupt bundle (1-bit payload flip) -> cleanly refused
        //           with clear diagnostic, local rebuild succeeds, corrupt
        //           incumbent is NOT overwritten.
        // ------------------------------------------------------------------
        let sig_v2_key = &stamps_c_src["cloudsync_cf_sig"].0;
        let sig_v2_digest = &stamps_c_src["cloudsync_cf_sig"].1;
        let sig_v2_entry = cache_dir.join(format!("cloudsync_cf_sig-{sig_v2_key}.archive-v2"));
        let mut corrupt_bytes = fs::read(&sig_v2_entry).expect("read sig v2 bundle");
        let last = corrupt_bytes.len() - 1;
        corrupt_bytes[last] ^= 0x01;
        fs::write(&sig_v2_entry, &corrupt_bytes).expect("write corrupt sig bundle");

        let target_d_corrupt = sandbox.path().join("target-out-d-corrupt");
        let (out_d_corrupt_proc, out_d_corrupt) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_d_corrupt,
            run_tag: "refuse-corrupt",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase4a",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let stdout_d_corrupt = String::from_utf8_lossy(&out_d_corrupt_proc.stdout);
        assert!(
            stdout_d_corrupt.contains("cargo:warning=native archive cache refused cloudsync_cf_sig (native archive BLAKE3 digest mismatch)"),
            "expected clear corrupt-bundle refusal diagnostic, got:\n{stdout_d_corrupt}"
        );
        assert!(
            stdout_d_corrupt.contains("cargo:warning=native archive cache publish refused for cloudsync_cf_sig (native archive BLAKE3 digest mismatch); incumbent preserved"),
            "expected clear no-overwrite publish diagnostic, got:\n{stdout_d_corrupt}"
        );
        assert!(
            has_object_file(&out_d_corrupt, "signature.o"),
            "corrupt cache entry must trigger real local rebuild"
        );
        let stamps_d_corrupt = read_stamps(&out_d_corrupt);
        assert_eq!(
            &stamps_d_corrupt["cloudsync_cf_sig"].0, sig_v2_key,
            "local rebuild after corrupt refusal must preserve exact input key"
        );
        let rebuilt_sig_bytes =
            fs::read(out_d_corrupt.join("cloudsync_cf_sig.lib")).expect("read rebuilt sig lib");
        assert_ne!(
            rebuilt_sig_bytes,
            corrupt_bytes[RECEIPT_HEADER_LEN..],
            "local rebuild must never reuse corrupt cached bytes"
        );
        assert!(
            rebuilt_sig_bytes
                .windows(b"cloudsync_qual_source_miss_marker_v2".len())
                .any(|w| w == b"cloudsync_qual_source_miss_marker_v2"),
            "local rebuild after corrupt refusal must contain clean freshly compiled symbol"
        );
        let _ = sig_v2_digest;
        assert_eq!(
            fs::read(&sig_v2_entry).expect("re-read corrupt incumbent"),
            corrupt_bytes,
            "corrupt incumbent in shared cache must NEVER be overwritten"
        );

        // ------------------------------------------------------------------
        // Phase 4b: Partial / truncated bundle (100-byte truncated header)
        //           -> cleanly refused with clear diagnostic, local rebuild
        //           succeeds, truncated incumbent is NOT overwritten.
        // ------------------------------------------------------------------
        let recycle_key = &stamps_a["cloudsync_os_recycle_lookup"].0;
        let recycle_entry =
            cache_dir.join(format!("cloudsync_os_recycle_lookup-{recycle_key}.archive-v2"));
        let full_recycle = fs::read(&recycle_entry).expect("read recycle bundle");
        let truncated_bytes = full_recycle[..100].to_vec();
        fs::write(&recycle_entry, &truncated_bytes).expect("write truncated bundle");

        let target_d_partial = sandbox.path().join("target-out-d-partial");
        let (out_d_partial_proc, out_d_partial) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_d_partial,
            run_tag: "refuse-partial",
            cache_dir: &cache_dir,
            jobserver_token: "-j --jobserver-auth=phase4b",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let stdout_d_partial = String::from_utf8_lossy(&out_d_partial_proc.stdout);
        assert!(
            stdout_d_partial.contains("cargo:warning=native archive cache refused cloudsync_os_recycle_lookup (truncated native archive receipt header)"),
            "expected clear truncated-bundle refusal diagnostic, got:\n{stdout_d_partial}"
        );
        assert!(
            stdout_d_partial.contains("cargo:warning=native archive cache publish refused for cloudsync_os_recycle_lookup (truncated native archive receipt header); incumbent preserved"),
            "expected clear truncated no-overwrite publish diagnostic, got:\n{stdout_d_partial}"
        );
        assert!(
            has_object_file(&out_d_partial, "os_recycle_lookup.o"),
            "truncated cache entry must trigger real local rebuild"
        );
        let _ = read_stamps(&out_d_partial);
        assert_eq!(
            fs::read(&recycle_entry).expect("re-read truncated incumbent"),
            truncated_bytes,
            "truncated incumbent in shared cache must NEVER be overwritten"
        );

        // ------------------------------------------------------------------
        // Phase 4c: Concurrent publication by two simultaneous real build-
        //           script processes against an empty private cache -> both
        //           succeed cleanly without clobbering or partial exposure,
        //           and a 3rd fresh output dir warms cleanly from it.
        // ------------------------------------------------------------------
        let conc_race_cache = sandbox.path().join("private-native-cache-concurrent");
        let (mut c1, o1) = build_command(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &sandbox.path().join("target-out-e1-race"),
            run_tag: "conc-race-1",
            cache_dir: &conc_race_cache,
            jobserver_token: "-j --jobserver-auth=phase4c-race-1",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let (mut c2, o2) = build_command(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &sandbox.path().join("target-out-e2-race"),
            run_tag: "conc-race-2",
            cache_dir: &conc_race_cache,
            jobserver_token: "-j --jobserver-auth=phase4c-race-2",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let barrier = std::sync::Barrier::new(2);
        let (res_e1, res_e2) = std::thread::scope(|s| {
            let b1 = &barrier;
            let b2 = &barrier;
            let h1 = s.spawn(move || {
                b1.wait();
                (c1.output().expect("concurrent producer 1"), o1)
            });
            let h2 = s.spawn(move || {
                b2.wait();
                (c2.output().expect("concurrent producer 2"), o2)
            });
            (h1.join().unwrap(), h2.join().unwrap())
        });
        for (label, (proc_out, out_dir)) in [("producer-1", res_e1), ("producer-2", res_e2)] {
            assert!(
                proc_out.status.success(),
                "concurrent {label} failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&proc_out.stdout),
                String::from_utf8_lossy(&proc_out.stderr)
            );
            let stdout = String::from_utf8_lossy(&proc_out.stdout);
            assert!(
                !stdout.contains("cargo:warning="),
                "unexpected warning during concurrent publication ({label}):\n{stdout}"
            );
            let _ = read_stamps(&out_dir);
        }
        let entries_after_race: Vec<_> = fs::read_dir(&conc_race_cache)
            .expect("read concurrent cache dir")
            .filter_map(Result::ok)
            .collect();
        assert_eq!(
            entries_after_race.len(),
            CACHED_LIBS.len(),
            "concurrent cache must hold only the 4 complete .archive-v2 bundles (no stray temp files)"
        );

        let target_e3 = sandbox.path().join("target-out-e3-verify");
        let (out_e3_proc, out_e3) = run_build_script(&RunSpec {
            build_script: &build_script,
            crate_dir: &crate_dir,
            target_root: &target_e3,
            run_tag: "conc-warm-verify",
            cache_dir: &conc_race_cache,
            jobserver_token: "-j --jobserver-auth=phase4c-verify",
            opt_level: "0",
            debug: "true",
            extra_env: &[],
        });
        let stdout_e3 = String::from_utf8_lossy(&out_e3_proc.stdout);
        assert!(
            !stdout_e3.contains("cargo:warning="),
            "unexpected warning reading concurrently published cache:\n{stdout_e3}"
        );
        let stamps_e3 = read_stamps(&out_e3);
        for &(lib, obj) in CACHED_LIBS {
            assert!(
                !has_object_file(&out_e3, obj),
                "reader after concurrent publication must hit cache for {lib}"
            );
            let lib_bytes = fs::read(out_e3.join(format!("{lib}.lib"))).expect("read e3 lib");
            let (key, digest) = &stamps_e3[lib];
            verify_cache_bundle(&conc_race_cache, lib, key, digest, &lib_bytes);
        }
    }
}
