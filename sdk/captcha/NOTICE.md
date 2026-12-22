# NOTICE — NWAFU CAS slider captcha solver

The Rust implementation in `sdk/rust/src/captcha.rs` and related files
(`wps365-sdk`, MIT) is an independent implementation for the Northwest A&F
University CAS slider captcha.

## Attribution

The protocol flow (`toSliderCaptcha` → `openSliderCaptcha` →
`verifySliderCaptcha`), the display-coordinate conversion
`moveLength = hole_x * 280 / bigImageWidth`, and the general shape of the
generated 19–22 point smoothstep drag track (monotonic `a`, small `b` wobble,
`c` intervals, float final `a`) were informed by the open-source
**`nju-unified-auth` 0.1.0** crate (author: nju-cli, MIT License):

- <https://crates.io/crates/nju-unified-auth>
- <https://docs.rs/crate/nju-unified-auth/latest>
- <https://docs.rs/nju-unified-auth/latest/src/nju_unified_auth/captcha.rs.html>

The upstream crate solves image matching with `ddddocr-tract`; this
implementation instead locates the hole with a pure-Rust alpha-outline /
white-stroke brightness correlation and has no OCR or model dependency. The
login state machine, retry/circuit-breaker policy, configuration, `safeSecure`
UTF-8 handling, standalone CLI and the image-decode/AES code here are original
to this repository.

No upstream source file is copied verbatim. Because the track generator and
protocol handling are derived from the upstream design, retain this attribution
and the upstream MIT license notice when redistributing this module. The
upstream MIT license is stated at the crate/docs.rs links above; its exact
copyright line should be taken from the upstream repository/crate release.

## Third-party Rust crates (via Cargo)

This module uses the already-declared `aes`, `base64`, `getrandom`, `serde`,
`serde_json` and `anyhow` crates plus `image 0.25` with only the `jpeg` and
`png` features. Their licenses are recorded in their crates and in
`Cargo.lock`; none are bundled model or data files.
