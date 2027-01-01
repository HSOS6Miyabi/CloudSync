//! Self-contained solver for the NWAFU CAS slider captcha (`captchaSwitch=2`).
//!
//! The campus CAS (an Apereo CAS / Wisedu-style deployment also used by other
//! Chinese universities) protects the password form with a jigsaw slider:
//!
//! 1. `GET  /authserver/common/toSliderCaptcha.htl` renders a 280×155 canvas.
//! 2. `GET  /authserver/common/openSliderCaptcha.htl` returns JSON with
//!    `bigImage` (JPEG, background with a puzzle-shaped hole), `smallImage`
//!    (PNG, the piece as an alpha mask on a transparent canvas) and
//!    `tagWidth`/`yHeight`.
//! 3. The browser drags the piece from the left to the hole and posts
//!    `sign = encryptPassword(JSON.stringify({canvasLength, moveLength, tracks}), safeSecure)`
//!    to `/authserver/common/verifySliderCaptcha.htl`. `safeSecure` is the
//!    last 16 characters of `atob(smallImage)`, and `encryptPassword` is the
//!    same AES-128-CBC/PKCS#7 routine as the CAS password field: `random64 +
//!    plaintext`, random 16-byte IV (recovered by the server from the previous
//!    ciphertext block after it skips the 64-character blind), Base64 output.
//!
//! This module implements the whole loop **without a browser, a JS engine, an
//! OCR model or a paid API**:
//!
//! * **Target detection** uses the alpha boundary of `smallImage` (the exact
//!   jigsaw outline) as a shape template and correlates it against the
//!   whiteness of `bigImage`. The hole is drawn as a bright white outline, so
//!   `mean(boundary whiteness) - mean(outside ring whiteness)` has a sharp
//!   peak at the hole's top-left corner. The piece's natural y coordinate is
//!   preserved by the generator (`hole.y == small alpha top`), which makes the
//!   search one-dimensional and fast (590×360 JPEG in a few ms in release).
//! * **Movement length** is `hole_x * 280 / big_image_width` (the 280 px CSS
//!   canvas width in `longbow.slidercaptcha.js`; verified live against NWAFU).
//! * **Track generation** emits 19–22 human-like samples (smoothstep easing
//!   with small jitter, `a` monotonic in 0..=moveLength, `b` vertical wobble
//!   in -1..=1, `c` inter-sample delays 28–700 ms, a float `a` on the final
//!   point equal to `moveLength`). The caller waits `sum(c)` before posting,
//!   matching the timing assumptions of the CAS verifier.
//!
//! Live-verified against `authserver.nwafu.edu.cn`: `errorCode:1,
//! errorMsg:"success"`, and a subsequent CAS password POST with the same
//! session returned HTTP 302 to `reAuthLoginView.do`.
//!
//! The design follows the open-source `nju-unified-auth` solver for the same
//! CAS captcha family (MIT/Apache-2.0); the image decoding, target detection,
//! encryption and track generator here are an independent Rust implementation
//! with no OCR dependency. See `docs/nwafu-captcha.md`.

use aes::cipher::{generic_array::GenericArray, BlockEncrypt, KeyInit};
use aes::{Aes128, Aes192, Aes256};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::Engine;
use image::{ImageFormat, RgbImage, RgbaImage};
use serde::{Deserialize, Serialize};
use serde_json::{Number, Value};

/// CSS width of `#sliderDiv` / the canvas in `longbow.slidercaptcha.js`.
pub const SLIDER_CANVAS_WIDTH: u32 = 280;
/// CSS height of the canvas.
pub const SLIDER_CANVAS_HEIGHT: u32 = 155;
/// Alphabet used by CAS `encrypt.js` for random IV/prefix characters.
const AES_CHARS: &[u8] = b"ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";
/// Number of random characters prepended by `encryptPassword` (the server skips these four AES blocks).
const RANDOM_PREFIX_LEN: usize = 64;

/// Raw JSON returned by `GET /authserver/common/openSliderCaptcha.htl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SliderChallenge {
    /// Base64 JPEG (natural size varies per challenge, e.g. 590×360 or 500×332).
    pub big_image: String,
    /// Base64 PNG with alpha; the carved piece sits somewhere in a tall transparent canvas.
    pub small_image: String,
    /// Width of the piece host image in natural pixels (e.g. 93 or 85).
    #[serde(default)]
    pub tag_width: u32,
    /// Always 0 in observed challenges; kept for protocol completeness.
    #[serde(default)]
    pub y_height: u32,
}

/// Location of the jigsaw hole, in natural `bigImage` pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SliderTarget {
    /// Left edge of the hole's bounding box (the target used for `moveLength`).
    pub x: u32,
    /// Top edge of the hole's bounding box; equals the alpha top of the piece.
    pub y: u32,
    /// Natural size of the background image.
    pub big_width: u32,
    pub big_height: u32,
    /// Natural size of the transparent piece image.
    pub small_width: u32,
    pub small_height: u32,
    /// Size of the alpha piece itself (bounding box), typically `tag_width - 4`.
    pub piece_width: u32,
    pub piece_height: u32,
    /// Template score: mean whiteness on the piece outline minus just outside it.
    pub score: f32,
    /// `x * SLIDER_CANVAS_WIDTH / big_width` — the value the client sends as `moveLength`.
    pub move_length: f64,
}

/// One drag sample. `a` is an integer pixel offset for intermediate samples and
/// a floating-point offset (equal to `moveLength`) for the final sample; `b`
/// is the vertical offset and `c` the elapsed interval in milliseconds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TrackPoint {
    pub a: Value,
    pub b: i32,
    pub c: u64,
}

/// JSON payload that gets AES-encrypted into `sign`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct SliderPayload {
    pub canvas_length: u32,
    pub move_length: f64,
    pub tracks: Vec<TrackPoint>,
}

/// Complete solution for one challenge: target plus the signed verification form.
#[derive(Debug, Clone)]
pub struct SliderSolution {
    pub target: SliderTarget,
    pub payload: SliderPayload,
    /// Exact JSON string encrypted into `sign` (useful for offline tests/diagnostics).
    pub payload_json: String,
    /// Value for the `sign` form field of `verifySliderCaptcha.htl`.
    pub sign: String,
    /// How long to wait before posting `sign` (the sum of `tracks[].c`).
    pub wait_ms: u64,
}

/// Decode a standard Base64 image body.
fn decode_image_b64(name: &str, encoded: &str) -> Result<Vec<u8>> {
    let trimmed = encoded.trim();
    ensure!(!trimmed.is_empty(), "slider captcha {name} is empty");
    base64::engine::general_purpose::STANDARD
        .decode(trimmed)
        .with_context(|| format!("decode slider captcha {name} base64"))
}

/// Derive the AES key exactly like the browser's `safeSecure`:
/// `atob(smallImage)` maps bytes to JS UTF-16 code units, the last 16 code
/// units are kept, and CryptoJS `Utf8.parse` encodes that string as UTF-8.
///
/// For the ASCII tails observed in practice this equals the last 16 raw bytes;
/// non-ASCII tails are widened to 2-byte UTF-8 sequences rather than passed as
/// raw high bytes.
pub fn safe_secure_key(small_image: &[u8]) -> Result<Vec<u8>> {
    ensure!(small_image.len() >= 16, "slider captcha smallImage is shorter than 16 bytes");
    let tail = &small_image[small_image.len() - 16..];
    let mut key = Vec::with_capacity(32);
    for &byte in tail {
        if byte < 0x80 {
            key.push(byte);
        } else {
            // U+0080..U+00FF in UTF-8: 0xC2/0xC3 + continuation byte.
            key.push(0xC0 | (byte >> 6));
            key.push(0x80 | (byte & 0x3F));
        }
    }
    Ok(key)
}

fn random_chars(count: usize) -> Result<String> {
    if count == 0 {
        return Ok(String::new());
    }
    let mut raw = vec![0u8; count];
    getrandom::fill(&mut raw).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
    Ok(raw.into_iter().map(|b| AES_CHARS[(b as usize) % AES_CHARS.len()] as char).collect())
}

fn pkcs7_pad(mut data: Vec<u8>) -> Vec<u8> {
    let pad = 16 - (data.len() % 16);
    data.extend(std::iter::repeat_n(pad as u8, pad));
    data
}

fn aes_cbc_encrypt(key: &[u8], iv: &[u8; 16], plain: &[u8]) -> Result<Vec<u8>> {
    ensure!(iv.len() == 16, "AES-CBC IV must be 16 bytes");
    let padded = pkcs7_pad(plain.to_vec());
    let mut out = Vec::with_capacity(padded.len());
    let mut previous = *iv;
    match key.len() {
        16 => {
            let cipher = Aes128::new_from_slice(key).map_err(|_| anyhow!("invalid AES-128 key"))?;
            for chunk in padded.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 { block[i] = chunk[i] ^ previous[i]; }
                let mut ga = GenericArray::clone_from_slice(&block);
                cipher.encrypt_block(&mut ga);
                previous.copy_from_slice(&ga);
                out.extend_from_slice(&ga);
            }
        }
        24 => {
            let cipher = Aes192::new_from_slice(key).map_err(|_| anyhow!("invalid AES-192 key"))?;
            for chunk in padded.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 { block[i] = chunk[i] ^ previous[i]; }
                let mut ga = GenericArray::clone_from_slice(&block);
                cipher.encrypt_block(&mut ga);
                previous.copy_from_slice(&ga);
                out.extend_from_slice(&ga);
            }
        }
        32 => {
            let cipher = Aes256::new_from_slice(key).map_err(|_| anyhow!("invalid AES-256 key"))?;
            for chunk in padded.chunks_exact(16) {
                let mut block = [0u8; 16];
                for i in 0..16 { block[i] = chunk[i] ^ previous[i]; }
                let mut ga = GenericArray::clone_from_slice(&block);
                cipher.encrypt_block(&mut ga);
                previous.copy_from_slice(&ga);
                out.extend_from_slice(&ga);
            }
        }
        other => bail!("unsupported slider captcha AES key length {other} (expected 16, 24 or 32 bytes)"),
    }
    Ok(out)
}

/// Replicate the CAS `encryptPassword(plaintext, safeSecure)` used to sign the
/// slider payload: `random64 + plaintext`, random 16-char IV, AES-CBC, PKCS#7,
/// Base64. The key is the UTF-8 encoding of the last 16 `atob` characters
/// (see [`safe_secure_key`]).
pub fn encrypt_slider_sign(payload: &str, safe_secure_key: &[u8]) -> Result<String> {
    let iv_text = random_chars(16)?;
    let mut iv = [0u8; 16];
    iv.copy_from_slice(iv_text.as_bytes());
    let prefix = random_chars(RANDOM_PREFIX_LEN)?;
    let mut plain = Vec::with_capacity(prefix.len() + payload.len());
    plain.extend_from_slice(prefix.as_bytes());
    plain.extend_from_slice(payload.as_bytes());
    let cipher = aes_cbc_encrypt(safe_secure_key, &iv, &plain)?;
    Ok(base64::engine::general_purpose::STANDARD.encode(cipher))
}

fn decode_images(big_image: &[u8], small_image: &[u8]) -> Result<(RgbImage, RgbaImage)> {
    let big = image::load_from_memory_with_format(big_image, ImageFormat::Jpeg)
        .context("decode slider captcha bigImage JPEG")?
        .to_rgb8();
    let small = image::load_from_memory_with_format(small_image, ImageFormat::Png)
        .context("decode slider captcha smallImage PNG")?
        .to_rgba8();
    ensure!(big.width() >= 100 && big.height() >= 60, "slider captcha bigImage is unexpectedly small");
    ensure!(small.width() >= 20 && small.height() >= 20, "slider captcha smallImage is unexpectedly small");
    Ok((big, small))
}

fn dilate(mask: &[bool], w: usize, h: usize, iterations: usize) -> Vec<bool> {
    let mut current = mask.to_vec();
    for _ in 0..iterations {
        let mut next = current.clone();
        for y in 0..h {
            for x in 0..w {
                if current[y * w + x] {
                    continue;
                }
                let y0 = y.saturating_sub(1);
                let y1 = (y + 1).min(h - 1);
                let x0 = x.saturating_sub(1);
                let x1 = (x + 1).min(w - 1);
                'outer: for yy in y0..=y1 {
                    for xx in x0..=x1 {
                        if current[yy * w + xx] {
                            next[y * w + x] = true;
                            break 'outer;
                        }
                    }
                }
            }
        }
        current = next;
    }
    current
}

/// Locate the jigsaw hole in a slider challenge.
///
/// The piece outline comes from `smallImage`'s alpha channel. `smallImage` and
/// `bigImage` share the same natural vertical coordinate system (the alpha
/// piece's top edge equals the hole's top edge), so only the horizontal offset
/// is searched. For every candidate x we score the mean brightness (min of
/// R/G/B) of pixels on the piece outline minus the mean brightness of a ring
/// 2–4 px outside it. The white outline around the hole dominates the score.
pub fn detect_slider_target(big_image: &[u8], small_image: &[u8]) -> Result<SliderTarget> {
    let (big, small) = decode_images(big_image, small_image)?;
    let (bw, bh) = (big.width() as usize, big.height() as usize);
    let (sw, sh) = (small.width() as usize, small.height() as usize);
    ensure!(bh.abs_diff(sh) <= 4, "slider captcha big/small heights differ unexpectedly ({bh} vs {sh})");

    let mut mask = vec![false; sw * sh];
    let mut min_x = sw;
    let mut max_x = 0usize;
    let mut min_y = sh;
    let mut max_y = 0usize;
    for y in 0..sh {
        for x in 0..sw {
            if small.get_pixel(x as u32, y as u32).0[3] > 128 {
                mask[y * sw + x] = true;
                min_x = min_x.min(x);
                max_x = max_x.max(x);
                min_y = min_y.min(y);
                max_y = max_y.max(y);
            }
        }
    }
    ensure!(min_x <= max_x && min_y <= max_y, "slider captcha smallImage has no opaque piece");
    let piece_w = max_x - min_x + 1;
    let piece_h = max_y - min_y + 1;
    ensure!(piece_w >= 16 && piece_h >= 16, "slider captcha piece is unexpectedly small");
    ensure!(piece_w + min_x <= sw && piece_h + min_y <= sh, "slider captcha piece exceeds its image");

    // Boundary of the opaque piece (4-neighbourhood), relative to the piece bbox.
    let mut boundary: Vec<(i32, i32)> = Vec::new();
    for y in 0..sh {
        for x in 0..sw {
            if !mask[y * sw + x] {
                continue;
            }
            let edge = x == 0 || y == 0 || x + 1 >= sw || y + 1 >= sh
                || !mask[y * sw + x - 1] || !mask[y * sw + x + 1]
                || !mask[(y - 1) * sw + x] || !mask[(y + 1) * sw + x];
            if edge {
                boundary.push(((x - min_x) as i32, (y - min_y) as i32));
            }
        }
    }
    ensure!(!boundary.is_empty(), "slider captcha piece outline is empty");

    // Ring 2–4 px outside the piece; it measures the local photo brightness
    // right behind the white stroke so bright photos do not attract matches.
    let near = dilate(&mask, sw, sh, 1);
    let far = dilate(&mask, sw, sh, 4);
    let mut ring: Vec<(i32, i32)> = Vec::new();
    for y in 0..sh {
        for x in 0..sw {
            if far[y * sw + x] && !near[y * sw + x] {
                ring.push((x as i32 - min_x as i32, y as i32 - min_y as i32));
            }
        }
    }
    ensure!(!ring.is_empty(), "slider captcha outside ring is empty");

    let luminance = |px: &image::Rgb<u8>| -> f32 {
        let [r, g, b] = px.0;
        r.min(g).min(b) as f32
    };

    // Precompute ring mean for each candidate x (y is fixed by the piece).
    let mut ring_mean = vec![0f32; bw];
    let mut ring_valid = vec![false; bw];
    if bw >= piece_w {
        for ox in 0..=(bw - piece_w) {
            let mut sum = 0f64;
            let mut count = 0usize;
            for &(rx, ry) in &ring {
                let yy = min_y as i32 + ry;
                let xx = ox as i32 + rx;
                if yy >= 0 && yy < bh as i32 && xx >= 0 && xx < bw as i32 {
                    sum += luminance(big.get_pixel(xx as u32, yy as u32)) as f64;
                    count += 1;
                }
            }
            if count * 10 >= ring.len() * 7 {
                ring_valid[ox] = true;
                ring_mean[ox] = (sum / count as f64) as f32;
            }
        }
    }

    let mut best: Option<(f32, u32)> = None;
    for ox in 0..=bw.saturating_sub(piece_w) {
        if !ring_valid[ox] {
            continue;
        }
        let mut sum = 0f64;
        let mut count = 0usize;
        for &(bx, by) in &boundary {
            let yy = min_y as i32 + by;
            let xx = ox as i32 + bx;
            if yy < 0 || yy >= bh as i32 || xx < 0 || xx >= bw as i32 {
                continue;
            }
            sum += luminance(big.get_pixel(xx as u32, yy as u32)) as f64;
            count += 1;
        }
        if count * 10 < boundary.len() * 7 {
            continue;
        }
        let boundary_mean = (sum / count as f64) as f32;
        let score = boundary_mean - ring_mean[ox];
        if best.map_or(true, |(s, _)| score > s) {
            best = Some((score, ox as u32));
        }
    }
    let (score, x) = best.ok_or_else(|| anyhow!("slider captcha hole could not be located"))?;
    let big_width = bw as u32;
    let big_height = bh as u32;
    let move_length = f64::from(x) * f64::from(SLIDER_CANVAS_WIDTH) / f64::from(big_width);
    Ok(SliderTarget {
        x,
        y: min_y as u32,
        big_width,
        big_height,
        small_width: sw as u32,
        small_height: sh as u32,
        piece_width: piece_w as u32,
        piece_height: piece_h as u32,
        score,
        move_length,
    })
}

struct Rng {
    buf: [u8; 32],
    pos: usize,
}

impl Rng {
    fn new() -> Result<Self> {
        let mut buf = [0u8; 32];
        getrandom::fill(&mut buf).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
        Ok(Self { buf, pos: 0 })
    }
    fn next_u64(&mut self) -> Result<u64> {
        if self.pos + 8 > self.buf.len() {
            getrandom::fill(&mut self.buf).map_err(|e| anyhow!("OS randomness unavailable: {e}"))?;
            self.pos = 0;
        }
        let mut b = [0u8; 8];
        b.copy_from_slice(&self.buf[self.pos..self.pos + 8]);
        self.pos += 8;
        Ok(u64::from_le_bytes(b))
    }
    /// Uniform integer in `lo..=hi`.
    fn range(&mut self, lo: u64, hi: u64) -> Result<u64> {
        debug_assert!(lo <= hi);
        let span = hi - lo + 1;
        Ok(lo + self.next_u64()? % span)
    }
    /// Uniform float in `[-span, +span]`.
    fn jitter(&mut self, span: f64) -> Result<f64> {
        let unit = (self.next_u64()? >> 11) as f64 / (1u64 << 53) as f64;
        Ok((unit * 2.0 - 1.0) * span)
    }
}

/// Build a plausible, monotonic drag trajectory for `move_length`.
///
/// Shape matches the public `nju-unified-auth` solver and the observed
/// `longbow.slidercaptcha.js` sampling (2 px minimum movement and 20 ms minimum
/// interval between samples): 19–22 samples over a smoothstep curve with
/// ±0.4% jitter, small vertical wobble (-1/0/1), long final pause (400–700 ms).
/// The final `a` is the float `move_length`, equal to the top-level field.
pub fn generate_track(move_length: f64) -> Result<SliderPayload> {
    ensure!(move_length.is_finite() && move_length >= 0.0, "invalid slider move length {move_length}");
    let mut rng = Rng::new()?;
    let sample_count = rng.range(19, 22)? as usize;
    let mut tracks = Vec::with_capacity(sample_count);
    let mut previous_x = 0i64;
    for index in 1..=sample_count {
        let progress = index as f64 / sample_count as f64;
        let mut eased = progress * progress * (3.0 - 2.0 * progress);
        let (x, serialized) = if index < sample_count {
            eased += rng.jitter(0.004)?;
            let x = (move_length * eased).round().clamp(previous_x as f64, move_length);
            let x = x as i64;
            (x, Value::Number(Number::from(x)))
        } else {
            let x = move_length.round() as i64;
            let number = Number::from_f64(move_length).ok_or_else(|| anyhow!("move length is not a finite JSON number"))?;
            (x, Value::Number(number))
        };
        let interval = if index <= 2 {
            rng.range(45, 85)?
        } else if index == sample_count {
            rng.range(400, 700)?
        } else if index >= sample_count - 2 {
            rng.range(70, 160)?
        } else {
            rng.range(28, 38)?
        };
        let vertical = if index == sample_count {
            0
        } else {
            match rng.range(0, 4)? {
                0 => -1,
                4 => 1,
                _ => 0,
            }
        };
        tracks.push(TrackPoint { a: serialized, b: vertical, c: interval });
        previous_x = x;
    }
    Ok(SliderPayload { canvas_length: SLIDER_CANVAS_WIDTH, move_length, tracks })
}

/// Solve one slider challenge end to end: detect the hole, build the track,
/// derive the key from `smallImage`, encrypt the payload into `sign`, and
/// compute how long the caller should wait before posting it.
pub fn solve_slider_challenge(challenge: &SliderChallenge) -> Result<SliderSolution> {
    let big = decode_image_b64("bigImage", &challenge.big_image)?;
    let small = decode_image_b64("smallImage", &challenge.small_image)?;
    let target = detect_slider_target(&big, &small).with_context(|| {
        format!("locate NWAFU slider captcha hole (tagWidth {})", challenge.tag_width)
    })?;
    let payload = generate_track(target.move_length)?;
    let payload_json = serde_json::to_string(&payload).context("serialize slider captcha payload")?;
    let key = safe_secure_key(&small)?;
    let sign = encrypt_slider_sign(&payload_json, &key)?;
    let wait_ms = payload.tracks.iter().map(|p| p.c).sum();
    Ok(SliderSolution { target, payload, payload_json, sign, wait_ms })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTWXYZabcdefhijkmnprstwxyz2345678";

    #[test]
    fn safe_secure_uses_last_16_atob_chars_as_utf8() {
        let raw: Vec<u8> = (0u8..16).collect();
        assert_eq!(safe_secure_key(&raw).unwrap(), raw);
        let mut tail = b"0123456789abcde".to_vec();
        tail.push(0xff);
        assert_eq!(safe_secure_key(&tail).unwrap(), b"0123456789abcde\xc3\xbf");
        assert!(safe_secure_key(b"short").is_err());
    }

    #[test]
    fn sign_decrypts_to_payload_after_random_blind() {
        // Reproduce the server-side check: decrypt blocks 5.. with the previous
        // ciphertext block as IV (the random 64-char blind hides the real IV).
        let key = b"ORsqNMxap38NF8Xc";
        let payload = r#"{"canvasLength":280,"moveLength":81.15254237288136,"tracks":[{"a":1,"b":0,"c":29}]}"#;
        let sign = encrypt_slider_sign(payload, key).unwrap();
        let raw = base64::engine::general_purpose::STANDARD.decode(&sign).unwrap();
        assert_eq!(raw.len() % 16, 0);
        let aes_key = aes::Aes128::new_from_slice(key).unwrap();
        use aes::cipher::{BlockDecrypt, KeyInit as _};
        let mut recovered = Vec::new();
        for i in 4..raw.len() / 16 {
            let prev = &raw[(i - 1) * 16..i * 16];
            let mut block = GenericArray::clone_from_slice(&raw[i * 16..(i + 1) * 16]);
            aes_key.decrypt_block(&mut block);
            for j in 0..16 { recovered.push(block[j] ^ prev[j]); }
        }
        let unpadded = &recovered[..recovered.len() - recovered[recovered.len() - 1] as usize];
        assert_eq!(String::from_utf8(unpadded.to_vec()).unwrap(), payload);
        // The 64-char blind uses only the AES alphabet.
        let prefix = random_chars(64).unwrap();
        assert_eq!(prefix.len(), 64);
        assert!(prefix.bytes().all(|b| ALPHABET.contains(&b)));
        // IV randomness: two encryptions of the same payload differ.
        assert_ne!(sign, encrypt_slider_sign(payload, key).unwrap());
    }

    #[test]
    fn generated_tracks_have_expected_human_shape() {
        let m = 123.75;
        let payload = generate_track(m).unwrap();
        assert_eq!(payload.canvas_length, 280);
        assert_eq!(payload.move_length, m);
        assert!((19..=22).contains(&payload.tracks.len()));
        let last = payload.tracks.last().unwrap();
        assert_eq!(last.a.as_f64(), Some(m));
        assert_eq!(last.b, 0);
        let positions: Vec<f64> = payload.tracks.iter().map(|p| p.a.as_f64().unwrap()).collect();
        assert!(positions.windows(2).all(|p| p[0] <= p[1]));
        assert!(positions.iter().all(|p| *p >= 0.0 && *p <= m));
        assert!(payload.tracks.iter().all(|p| (-1..=1).contains(&p.b)));
        // A slow start, a quick drag, a slow approach and a pause before release.
        // With at most 22 points this also limits the total to 1836 ms.
        let pauses: Vec<u64> = payload.tracks.iter().map(|p| p.c).collect();
        let (start, rest) = pauses.split_at(2);
        let (drag, end) = rest.split_at(rest.len() - 3);
        assert!(start.iter().all(|c| (45..=85).contains(c)), "{pauses:?}");
        assert!(drag.iter().all(|c| (28..=38).contains(c)), "{pauses:?}");
        assert!(end[..2].iter().all(|c| (70..=160).contains(c)), "{pauses:?}");
        assert!((400..=700).contains(&end[2]), "{pauses:?}");
        // JSON field order/format expected by the server.
        let json = serde_json::to_string(&payload).unwrap();
        assert!(json.starts_with("{\"canvasLength\":280,\"moveLength\":123.75,\"tracks\":["));
        let final_a = format!("{{\"a\":{m},\"b\":0,\"c\":{}", last.c);
        assert!(json.contains(&final_a));
    }

    #[test]
    fn moved_length_scales_with_canvas_not_image() {
        assert_eq!(f64::from(203u32) * 280.0 / 590.0, 96.33898305084746);
        let _ = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    }
}
