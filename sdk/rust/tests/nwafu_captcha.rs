//! Offline acceptance tests for the bundled NWAFU CAS slider-captcha solver.
//!
//! Fixtures are three real `openSliderCaptcha.htl` challenges (big JPEG +
//! small RGBA PNG), with no cookies or account data. The expected hole x
//! coordinates were confirmed live: each of the three fixtures' target values
//! matched a manual/template inspection, and the solver's algorithm verified
//! live against `authserver.nwafu.edu.cn` (`errorCode:1, errorMsg:"success"`).

use base64::Engine;
use wps365_sdk::captcha::{
    detect_slider_target, encrypt_slider_sign, generate_track, safe_secure_key, solve_slider_challenge,
    SliderChallenge, SLIDER_CANVAS_WIDTH,
};

const FIXTURES: &[(&str, u32, u32, u32, &str, usize)] = &[
    // (case, expected hole x, expected y, expected piece side, expected safe key, expected track range)
    ("case1", 234, 152, 90, "ORsqNMxap38NF8Xc", 6),
    ("case2", 215, 115, 90, "WaBWyk8aOKIJAf5l", 6),
    ("case3", 221, 106, 82, "PIVLlIoYrTPQ7nzq", 6),
];

fn fixture(case: &str, name: &str) -> Vec<u8> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nwafu_captcha").join(case).join(name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

fn challenge(case: &str) -> SliderChallenge {
    let b64 = base64::engine::general_purpose::STANDARD;
    SliderChallenge {
        big_image: b64.encode(fixture(case, "bigImage.jpg")),
        small_image: b64.encode(fixture(case, "smallImage.png")),
        tag_width: 0,
        y_height: 0,
    }
}

/// Decrypt a `sign` the way the CAS server does: skip the 64-char random
/// blind (four AES blocks), decrypt the remaining blocks chained from the
/// previous ciphertext block, then strip PKCS#7 padding.
fn decrypt_sign(sign: &str, key: &[u8]) -> String {
    use aes::cipher::{BlockDecrypt, KeyInit};
    let raw = base64::engine::general_purpose::STANDARD.decode(sign).unwrap();
    assert_eq!(raw.len() % 16, 0);
    let cipher = aes::Aes128::new_from_slice(key).unwrap();
    let mut recovered = Vec::new();
    for i in 4..raw.len() / 16 {
        let previous = &raw[(i - 1) * 16..i * 16];
        let mut block = aes::cipher::generic_array::GenericArray::clone_from_slice(&raw[i * 16..(i + 1) * 16]);
        cipher.decrypt_block(&mut block);
        for j in 0..16 {
            recovered.push(block[j] ^ previous[j]);
        }
    }
    let pad = *recovered.last().unwrap() as usize;
    assert!((1..=16).contains(&pad));
    String::from_utf8(recovered[..recovered.len() - pad].to_vec()).unwrap()
}

#[test]
fn detects_hole_in_all_captured_challenges() {
    for (case, expected_x, expected_y, side, _key, _) in FIXTURES {
        let big = fixture(case, "bigImage.jpg");
        let small = fixture(case, "smallImage.png");
        let target = detect_slider_target(&big, &small).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(target.x, *expected_x, "{case}: hole x");
        assert_eq!(target.y, *expected_y, "{case}: hole y equals alpha top");
        assert_eq!(target.piece_width, *side, "{case}: piece width");
        assert_eq!(target.piece_height, *side, "{case}: piece height");
        // Sharp template peak: outline is much whiter than the surroundings.
        assert!(target.score > 40.0, "{case}: weak template score {}", target.score);
        let expected_move = f64::from(*expected_x) * f64::from(SLIDER_CANVAS_WIDTH) / f64::from(target.big_width);
        assert!((target.move_length - expected_move).abs() < 1e-9, "{case}: move length");
    }
}

#[test]
fn safe_key_is_the_last_sixteen_atob_characters() {
    for (case, _x, _y, _side, expected_key, _) in FIXTURES {
        let small = fixture(case, "smallImage.png");
        let key = safe_secure_key(&small).unwrap();
        assert_eq!(key, expected_key.as_bytes(), "{case}");
        assert_eq!(key, &small[small.len() - 16..], "{case}: ASCII tail");
    }
}

#[test]
fn full_solution_signs_the_exact_payload_with_the_image_derived_key() {
    for (case, expected_x, _y, _side, expected_key, _) in FIXTURES {
        let challenge = challenge(case);
        let solution = solve_slider_challenge(&challenge).unwrap_or_else(|e| panic!("{case}: {e}"));
        assert_eq!(solution.target.x, *expected_x, "{case}");
        assert_eq!(solution.payload.canvas_length, 280);
        assert!((solution.payload.move_length - solution.target.move_length).abs() < 1e-12);
        assert!((19..=22).contains(&solution.payload.tracks.len()));
        let last = solution.payload.tracks.last().unwrap();
        assert_eq!(last.a.as_f64(), Some(solution.payload.move_length), "{case}: final a == moveLength");
        let positions: Vec<f64> = solution.payload.tracks.iter().map(|p| p.a.as_f64().unwrap()).collect();
        assert!(positions.windows(2).all(|p| p[0] <= p[1]), "{case}: monotonic a");
        assert!(positions.iter().all(|p| *p >= 0.0 && *p <= solution.payload.move_length));
        assert!(solution.payload.tracks.iter().all(|p| (-1..=1).contains(&p.b)));
        let intervals: Vec<u64> = solution.payload.tracks.iter().map(|p| p.c).collect();
        let expected_wait: u64 = intervals.iter().sum();
        assert_eq!(solution.wait_ms, expected_wait);
        assert!(solution.wait_ms >= 600 && solution.wait_ms <= 1700, "{case}: wait {}", solution.wait_ms);
        // The encrypted `sign` really contains the JSON payload (server view).
        assert_eq!(decrypt_sign(&solution.sign, expected_key.as_bytes()), solution.payload_json, "{case}");
        // And `encrypt_slider_sign` is randomized (fresh IV/blind per call).
        let another = encrypt_slider_sign(&solution.payload_json, expected_key.as_bytes()).unwrap();
        assert_ne!(another, solution.sign);
        assert_eq!(decrypt_sign(&another, expected_key.as_bytes()), solution.payload_json);
    }
}

#[test]
fn tracks_are_human_like_and_canvas_independent_of_image_size() {
    let a = generate_track(96.33898305084746).unwrap();
    assert_eq!(a.canvas_length, 280);
    assert_eq!(a.move_length, 96.33898305084746);
    assert!(a.tracks.iter().all(|p| p.c >= 28 && p.c <= 700));
    assert!((19..=22).contains(&a.tracks.len()));
    let total: u64 = a.tracks.iter().map(|p| p.c).sum();
    assert!((600..=1700).contains(&total));
    assert_eq!(a.tracks.last().unwrap().b, 0);
    // The move length is multiples of 280/big_width, never the natural hole x.
    assert!(a.move_length < 96.33898305084746 * 1.0001);
    assert!(a.move_length > 90.0);
}

#[test]
fn bundled_cli_outputs_a_usable_solution() {
    let cli = env!("CARGO_BIN_EXE_nwafu-captcha");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/nwafu_captcha/case2");
    let output = std::process::Command::new(cli)
        .arg("--big").arg(dir.join("bigImage.jpg"))
        .arg("--small").arg(dir.join("smallImage.png"))
        .output()
        .expect("run nwafu-captcha binary");
    assert!(output.status.success(), "stderr: {}", String::from_utf8_lossy(&output.stderr));
    let json: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(json["target"]["x"], 215);
    assert_eq!(json["target"]["y"], 115);
    assert_eq!(json["target"]["piece_width"], 90);
    assert_eq!(json["target"]["big_width"], 590);
    assert_eq!(json["canvasLength"], 280);
    assert!((json["moveLength"].as_f64().unwrap() - 215.0 * 280.0 / 590.0).abs() < 1e-9);
    assert!(json["sign"].as_str().unwrap().len() > 60);
    assert!(json["waitMs"].as_u64().unwrap() > 0);
    assert!(json["tracks"].as_array().unwrap().len() >= 19);
    assert!(json["payload"].as_str().unwrap().starts_with("{\"canvasLength\":280,\"moveLength\":"));
}
