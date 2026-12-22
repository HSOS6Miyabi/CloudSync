//! rclone-style mount tuning options, size/duration parsing and backend
//! auto-tuning. All values are validated here and passed to the helper as an
//! already-resolved `Effective` set; explicit CLI flags override the profile
//! (including explicit zeros).

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};

/// Backend capability summary used by the auto-tuner. Deliberately small and
/// independent from any specific storage implementation.
#[derive(Clone, Debug)]
pub struct Caps {
    pub driver: String,
    pub label: String,
    pub local: bool,
    pub range_reads: bool,
    pub streaming_only: bool,
    pub proxy_only: bool,
    pub prefer_proxy: bool,
    pub no_cache: bool,
    pub read_only: bool,
}

impl Caps {
    pub fn local(driver: &str, label: &str, read_only: bool) -> Self {
        Self { driver: driver.into(), label: label.into(), local: true, range_reads: true, streaming_only: false, proxy_only: false, prefer_proxy: false, no_cache: false, read_only }
    }
    /// CloudSync direct-storage remote backends (S3/WebDAV/SFTP/FTP): range
    /// reads are available, writes are random (publish replaces whole objects).
    pub fn remote(driver: &str, label: &str, read_only: bool) -> Self {
        Self { driver: driver.into(), label: label.into(), local: false, range_reads: true, streaming_only: false, proxy_only: false, prefer_proxy: false, no_cache: false, read_only }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Effective {
    pub profile: String,
    pub cache_mode: String,
    pub cache_dir: String,
    pub cache_max_size: u64,
    pub cache_max_age_ms: u64,
    pub read_ahead: u64,
    pub read_chunk_size: u64,
    pub read_chunk_size_limit: u64,
    pub buffer_size: u64,
    pub dir_cache_time_ms: u64,
    pub attr_timeout_ms: u64,
    pub read_only: bool,
    pub network_mode: bool,
    pub volname: String,
}

impl Effective {
    pub fn cache_enabled(&self) -> bool { self.cache_mode != "off" }
    pub fn cache_max_size_label(&self) -> String {
        if self.cache_max_size == 0 { "unlimited".into() } else { format_size(self.cache_max_size) }
    }
    pub fn cache_max_age_label(&self) -> String {
        if self.cache_max_age_ms == 0 { "never".into() } else { format_duration_ms(self.cache_max_age_ms) }
    }
    pub fn read_ahead_label(&self) -> String {
        if self.read_ahead == 0 { "disabled".into() } else { format_size(self.read_ahead) }
    }
    pub fn read_chunk_size_label(&self) -> String { format_size(self.read_chunk_size) }
    pub fn read_chunk_size_limit_label(&self) -> String {
        if self.read_chunk_size_limit == 0 { "unlimited".into() } else { format_size(self.read_chunk_size_limit) }
    }
    pub fn dir_cache_time_label(&self) -> String {
        if self.dir_cache_time_ms == 0 { "disabled".into() } else { format_duration_ms(self.dir_cache_time_ms) }
    }
    pub fn attr_timeout_label(&self) -> String {
        if self.attr_timeout_ms == 0 { "disabled".into() } else { format_duration_ms(self.attr_timeout_ms) }
    }
}

pub const CACHE_MODES: [&str; 5] = ["auto", "off", "minimal", "writes", "full"];

/// Raw option strings as they arrive from the CLI. `None` means "not
/// explicitly set"; every set field overrides the automatic profile.
#[derive(Clone, Debug, Default)]
pub struct RawOptions {
    pub cache_mode: Option<String>,
    pub cache_max_size: Option<String>,
    pub cache_max_age: Option<String>,
    pub cache_dir: Option<String>,
    pub read_ahead: Option<String>,
    pub read_chunk_size: Option<String>,
    pub read_chunk_size_limit: Option<String>,
    pub buffer_size: Option<String>,
    pub dir_cache_time: Option<String>,
    pub attr_timeout: Option<String>,
    pub read_only: Option<bool>,
    pub network_mode: Option<bool>,
    pub volname: Option<String>,
    pub debug: bool,
    /// Default cache directory used when caching is enabled and the user did
    /// not pass --vfs-cache-dir.
    pub default_cache_dir: String,
}

fn normalize_cache_mode(raw: &str) -> Result<String> {
    let mode = raw.trim().to_ascii_lowercase();
    if mode.is_empty() { return Ok("auto".into()); }
    ensure!(CACHE_MODES.contains(&mode.as_str()), "invalid --vfs-cache-mode {raw:?} (want auto, off, minimal, writes or full)");
    Ok(mode)
}

/// Resolve the backend capability profile and apply explicit overrides.
pub fn resolve(raw: &RawOptions, caps: &Caps) -> Result<Effective> {
    let requested_mode = normalize_cache_mode(raw.cache_mode.as_deref().unwrap_or("auto"))?;
    let read_chunk_size = parse_size_opt(raw.read_chunk_size.as_deref(), "--vfs-read-chunk-size")?;
    if raw.read_chunk_size.is_some() && read_chunk_size == 0 {
        bail!("--vfs-read-chunk-size must be greater than 0; omit the flag to use the automatic profile value");
    }
    if let Some(v) = &raw.volname {
        ensure!(!v.contains('\0'), "--volname must not contain NUL characters");
    }

    // Profiles are identical to the proven OpenList mount profiles.
    let profile: &str;
    let mut eff = Effective {
        profile: String::new(), cache_mode: String::new(), cache_dir: String::new(),
        cache_max_size: 0, cache_max_age_ms: 0, read_ahead: 0,
        read_chunk_size: 0, read_chunk_size_limit: 0, buffer_size: 0,
        dir_cache_time_ms: 0, attr_timeout_ms: 0,
        read_only: raw.read_only.unwrap_or(false) || caps.read_only,
        network_mode: raw.network_mode.unwrap_or(true),
        volname: raw.volname.clone().unwrap_or_else(|| "CloudSync".into()),
    };
    let step = 1u64 << 20;
    if caps.local {
        profile = "local";
        eff.cache_mode = "off".into();
        eff.read_chunk_size = 256 << 10;
        eff.buffer_size = 256 << 10;
        eff.dir_cache_time_ms = 1000;
        eff.attr_timeout_ms = 1000;
    } else if caps.streaming_only || !caps.range_reads || caps.proxy_only || caps.prefer_proxy || caps.no_cache {
        profile = if caps.streaming_only || !caps.range_reads { "streaming" } else { "generic" };
        eff.cache_mode = "full".into();
        eff.cache_max_size = 20 << 30;
        eff.cache_max_age_ms = 24 * 3600 * 1000;
        eff.read_ahead = 32 * step;
        eff.read_chunk_size = 8 * step;
        eff.read_chunk_size_limit = 256 * step;
        eff.buffer_size = step;
        eff.dir_cache_time_ms = 5 * 60 * 1000;
        eff.attr_timeout_ms = 1000;
    } else {
        profile = "cloud";
        eff.cache_mode = "full".into();
        eff.cache_max_size = 10 << 30;
        eff.cache_max_age_ms = 24 * 3600 * 1000;
        eff.read_ahead = 16 * step;
        eff.read_chunk_size = 4 * step;
        eff.read_chunk_size_limit = 64 * step;
        eff.buffer_size = step;
        eff.dir_cache_time_ms = 60 * 1000;
        eff.attr_timeout_ms = 1000;
    }
    eff.profile = profile.to_string();

    // A concrete --vfs-cache-mode always wins; "auto" keeps the profile value.
    if requested_mode != "auto" { eff.cache_mode = requested_mode; }
    if let Some(v) = raw.cache_max_size.as_deref() { eff.cache_max_size = parse_size(v).context("--vfs-cache-max-size")?; }
    if let Some(v) = raw.cache_max_age.as_deref() { eff.cache_max_age_ms = parse_duration_ms(v).context("--vfs-cache-max-age")?; }
    if let Some(v) = raw.read_ahead.as_deref() { eff.read_ahead = parse_size(v).context("--vfs-read-ahead")?; }
    if let Some(v) = raw.read_chunk_size.as_deref() { eff.read_chunk_size = parse_size(v).context("--vfs-read-chunk-size")?; }
    if let Some(v) = raw.read_chunk_size_limit.as_deref() { eff.read_chunk_size_limit = parse_size(v).context("--vfs-read-chunk-size-limit")?; }
    if let Some(v) = raw.buffer_size.as_deref() { eff.buffer_size = parse_size(v).context("--buffer-size")?; }
    if let Some(v) = raw.dir_cache_time.as_deref() { eff.dir_cache_time_ms = parse_duration_ms(v).context("--dir-cache-time")?; }
    if let Some(v) = raw.attr_timeout.as_deref() { eff.attr_timeout_ms = parse_duration_ms(v).context("--attr-timeout")?; }

    let streaming = !caps.local && (caps.streaming_only || !caps.range_reads);
    if streaming && eff.cache_mode == "off" {
        bail!("--vfs-cache-mode=off cannot be used with backend {:?}: it does not support range reads; use auto, minimal, writes or full", caps.driver);
    }
    if eff.read_chunk_size == 0 { eff.read_chunk_size = 4 << 20; }
    if eff.read_chunk_size_limit > 0 && eff.read_chunk_size_limit < eff.read_chunk_size {
        bail!("--vfs-read-chunk-size-limit ({}) must be 0 (unlimited) or at least --vfs-read-chunk-size ({})", format_size(eff.read_chunk_size_limit), format_size(eff.read_chunk_size));
    }
    if eff.cache_mode != "off" {
        eff.cache_dir = match raw.cache_dir.as_deref() {
            Some(dir) => {
                ensure!(!dir.trim().is_empty(), "--vfs-cache-dir must not be empty when cache mode is {}", eff.cache_mode);
                dir.to_string()
            }
            None => raw.default_cache_dir.clone(),
        };
        ensure!(!eff.cache_dir.trim().is_empty(), "no cache directory available; pass --vfs-cache-dir");
    } else if let Some(dir) = raw.cache_dir.as_deref() {
        eff.cache_dir = dir.to_string();
    }
    Ok(eff)
}

fn parse_size_opt(value: Option<&str>, flag: &str) -> Result<u64> {
    match value {
        Some(v) => parse_size(v).with_context(|| format!("invalid value for {flag}")),
        None => Ok(0),
    }
}
fn parse_duration_opt(value: Option<&str>, flag: &str) -> Result<u64> {
    match value {
        Some(v) => parse_duration_ms(v).with_context(|| format!("invalid value for {flag}")),
        None => Ok(0),
    }
}

/// Parse rclone-like byte sizes. Single-letter and IEC suffixes are binary
/// (1024-based), matching rclone's SizeSuffix flags. `off`/`0` mean zero.
pub fn parse_size(raw: &str) -> Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty size");
    if s.eq_ignore_ascii_case("off") || s == "0" { return Ok(0); }
    let lower = s.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') { i += 1; }
    ensure!(i > 0, "invalid size {raw:?}");
    let num: f64 = lower[..i].parse().with_context(|| format!("invalid size {raw:?}"))?;
    ensure!(num.is_finite() && num >= 0.0, "invalid size {raw:?}");
    let suffix = lower[i..].trim();
    let mult: u64 = match suffix {
        "" | "b" | "byte" | "bytes" => 1,
        "k" | "kb" | "ki" | "kib" => 1 << 10,
        "m" | "mb" | "mi" | "mib" => 1 << 20,
        "g" | "gb" | "gi" | "gib" => 1 << 30,
        "t" | "tb" | "ti" | "tib" => 1 << 40,
        "p" | "pb" | "pi" | "pib" => 1 << 50,
        _ => bail!("unknown size suffix {suffix:?} in {raw:?}"),
    };
    let val = num * mult as f64;
    ensure!(val >= 0.0, "invalid size {raw:?}");
    // Clamp to the signed 64-bit range: the helper receives these values as
    // Go int64 fields, so 2^63 (which f64 rounds i64::MAX to) would fail to
    // decode and overflow Go's int64/time.Duration arithmetic.
    if !val.is_finite() || val >= 9_223_372_036_854_775_808.0 {
        return Ok(i64::MAX as u64);
    }
    Ok((val + 0.5) as u64)
}

/// Parse Go-style durations plus `d` (days) and `w` (weeks), as accepted by
/// the mount flags. `off`/`0` mean zero (disabled or never-expiring).
pub fn parse_duration_ms(raw: &str) -> Result<u64> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty duration");
    if s.eq_ignore_ascii_case("off") || s == "0" { return Ok(0); }
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut total_ms = 0f64;
    let mut parts = 0usize;
    while i < bytes.len() {
        let start = i;
        while i < bytes.len() && (bytes[i].is_ascii_digit() || bytes[i] == b'.') { i += 1; }
        ensure!(i > start, "invalid duration {raw:?}");
        let num: f64 = s[start..i].parse().with_context(|| format!("invalid duration {raw:?}"))?;
        ensure!(num.is_finite() && num >= 0.0, "invalid duration {raw:?}");
        let unit_start = i;
        while i < bytes.len() && !bytes[i].is_ascii_digit() && bytes[i] != b'.' { i += 1; }
        let unit = s[unit_start..i].trim();
        let factor_ms: f64 = match unit {
            "ns" => 1e-6, "us" | "µs" | "μs" => 1e-3,
            "ms" => 1.0, "s" => 1000.0, "m" => 60_000.0, "h" => 3_600_000.0,
            "d" => 86_400_000.0, "w" => 604_800_000.0,
            "" => bail!("duration {raw:?} is missing a unit (use ms, s, m, h, d or w)"),
            _ => bail!("unknown duration unit {unit:?} in {raw:?}"),
        };
        total_ms += num * factor_ms;
        if !total_ms.is_finite() || total_ms > 1e18 {
            total_ms = 1e18; // preserve range errors while avoiding f64 overflow
        }
        parts += 1;
        ensure!(parts <= 32, "duration {raw:?} has too many components");
    }
    // Go's time.Duration is int64 nanoseconds: ms must stay <= MaxInt64/1e6
    // and the Rust effective field (u64 ms) must stay representable as int64.
    const MAX_MS: u64 = (i64::MAX / 1_000_000) as u64;
    if total_ms >= MAX_MS as f64 {
        return Ok(MAX_MS);
    }
    Ok((total_ms + 0.5) as u64)
}

pub fn format_size(bytes: u64) -> String {
    const UNITS: [&str; 6] = ["B", "Ki", "Mi", "Gi", "Ti", "Pi"];
    if bytes < 1024 { return format!("{bytes}B"); }
    let mut value = bytes as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 { value /= 1024.0; idx += 1; }
    let text = if (value - value.round()).abs() < 0.005 { format!("{:.0}", value) } else { format!("{:.2}", value) };
    format!("{text}{}", UNITS[idx])
}

pub fn format_duration_ms(ms: u64) -> String {
    if ms == 0 { return "0s".into(); }
    if ms % 3_600_000 == 0 { return format!("{}h", ms / 3_600_000); }
    if ms % 60_000 == 0 { return format!("{}m", ms / 60_000); }
    if ms % 1000 == 0 { return format!("{}s", ms / 1000); }
    format!("{ms}ms")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sizes_like_rclone() {
        assert_eq!(parse_size("0").unwrap(), 0);
        assert_eq!(parse_size("off").unwrap(), 0);
        assert_eq!(parse_size("512").unwrap(), 512);
        assert_eq!(parse_size("32Ki").unwrap(), 32 * 1024);
        assert_eq!(parse_size("32K").unwrap(), 32 * 1024);
        assert_eq!(parse_size("1.5Mi").unwrap(), 1024 * 1024 + 512 * 1024);
        assert_eq!(parse_size("10G").unwrap(), 10 << 30);
        assert_eq!(parse_size("10Gi").unwrap(), 10 << 30);
        assert_eq!(parse_size("2Ti").unwrap(), 2 << 40);
        assert!(parse_size("").is_err());
        assert!(parse_size("abc").is_err());
        assert!(parse_size("10XB").is_err());
        assert!(parse_size("-1").is_err());
    }

    #[test]
    fn parses_durations_like_rclone() {
        assert_eq!(parse_duration_ms("0").unwrap(), 0);
        assert_eq!(parse_duration_ms("off").unwrap(), 0);
        assert_eq!(parse_duration_ms("500ms").unwrap(), 500);
        assert_eq!(parse_duration_ms("30s").unwrap(), 30_000);
        assert_eq!(parse_duration_ms("1m").unwrap(), 60_000);
        assert_eq!(parse_duration_ms("1.5h").unwrap(), 5_400_000);
        assert_eq!(parse_duration_ms("24h").unwrap(), 86_400_000);
        assert_eq!(parse_duration_ms("7d").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_duration_ms("1w").unwrap(), 7 * 86_400_000);
        assert_eq!(parse_duration_ms("1h30m").unwrap(), 5_400_000);
        assert!(parse_duration_ms("").is_err());
        assert!(parse_duration_ms("30").is_err());
        assert!(parse_duration_ms("30x").is_err());
    }

    #[test]
    fn clamps_i64_edge_sizes_and_durations_for_go_helper() {
        // Values at/above 2^63 would not fit the Go helper's int64 fields.
        assert_eq!(parse_size("9223372036854775807").unwrap(), i64::MAX as u64);
        assert_eq!(parse_size("9223372036854775808").unwrap(), i64::MAX as u64);
        assert_eq!(parse_size("999999999999999999999999999P").unwrap(), i64::MAX as u64);
        assert!(parse_size("9EiB").is_err()); // unknown suffix still rejected
        let max_ms = (i64::MAX / 1_000_000) as u64;
        assert_eq!(parse_duration_ms("9223372036854ms").unwrap(), max_ms);
        assert_eq!(parse_duration_ms("9223372036854s").unwrap(), max_ms);
        assert_eq!(parse_duration_ms("999999999999999999999999999w").unwrap(), max_ms);
        // Resulting effective values stay inside the Go int64/time.Duration range.
        let eff = resolve(&RawOptions {
            cache_dir: Some("C:/c".into()),
            cache_max_size: Some("999999999999999999999999P".into()),
            cache_max_age: Some("999999999999999999w".into()),
            read_ahead: Some("999999999999999999999999P".into()),
            read_chunk_size: Some("4Mi".into()),
            read_chunk_size_limit: Some("999999999999999999999999P".into()),
            dir_cache_time: Some("999999999999999999w".into()),
            attr_timeout: Some("999999999999999999w".into()),
            ..Default::default()
        }, &Caps::remote("s3", "S3", false)).unwrap();
        assert_eq!(eff.cache_max_size, i64::MAX as u64);
        assert_eq!(eff.read_ahead, i64::MAX as u64);
        assert_eq!(eff.cache_max_age_ms, max_ms);
        assert_eq!(eff.dir_cache_time_ms, max_ms);
        assert_eq!(eff.attr_timeout_ms, max_ms);
        assert!(eff.cache_max_age_ms <= i64::MAX as u64 / 1_000_000);
        assert!(eff.cache_max_size <= i64::MAX as u64);
    }

    #[test]
    fn network_mode_defaults_on_and_can_be_disabled() {
        let caps = Caps::local("local", "local", false);
        let eff = resolve(&RawOptions { default_cache_dir: "/tmp/c".into(), ..Default::default() }, &caps).unwrap();
        assert!(eff.network_mode, "network mode must default to true on Windows");
        let eff = resolve(&RawOptions { network_mode: Some(false), default_cache_dir: "/tmp/c".into(), ..Default::default() }, &caps).unwrap();
        assert!(!eff.network_mode);
    }

    #[test]
    fn auto_profile_for_cloud_and_local() {
        let local = resolve(&RawOptions { default_cache_dir: "C:/cache".into(), ..Default::default() }, &Caps::local("local", "local", false)).unwrap();
        assert_eq!(local.profile, "local");
        assert_eq!(local.cache_mode, "off");
        assert_eq!(local.read_chunk_size, 256 << 10);
        assert_eq!(local.read_ahead, 0);
        assert_eq!(local.cache_dir, "");

        let cloud = resolve(&RawOptions { default_cache_dir: "C:/cache".into(), ..Default::default() }, &Caps::remote("s3", "S3", false)).unwrap();
        assert_eq!(cloud.profile, "cloud");
        assert_eq!(cloud.cache_mode, "full");
        assert_eq!(cloud.cache_max_size, 10 << 30);
        assert_eq!(cloud.cache_max_age_ms, 24 * 3600 * 1000);
        assert_eq!(cloud.read_chunk_size, 4 << 20);
        assert_eq!(cloud.read_chunk_size_limit, 64 << 20);
        assert_eq!(cloud.read_ahead, 16 << 20);
        assert_eq!(cloud.dir_cache_time_ms, 60_000);
        assert_eq!(cloud.cache_dir, "C:/cache");

        let streaming = resolve(&RawOptions { default_cache_dir: "C:/cache".into(), ..Default::default() }, &Caps { range_reads: false, ..Caps::remote("legacy", "legacy", false) }).unwrap();
        assert_eq!(streaming.profile, "streaming");
        assert_eq!(streaming.cache_max_size, 20 << 30);
        assert_eq!(streaming.read_chunk_size, 8 << 20);
    }

    #[test]
    fn explicit_flags_override_profile_including_zero() {
        let raw = RawOptions {
            cache_mode: Some("writes".into()),
            cache_max_size: Some("4Gi".into()),
            cache_max_age: Some("1h".into()),
            read_ahead: Some("64Mi".into()),
            read_chunk_size: Some("1Mi".into()),
            read_chunk_size_limit: Some("8Mi".into()),
            buffer_size: Some("0".into()),
            dir_cache_time: Some("off".into()),
            attr_timeout: Some("0".into()),
            volname: Some("MyCloud".into()),
            read_only: Some(true),
            default_cache_dir: "C:/cache".into(),
            ..Default::default()
        };
        let eff = resolve(&raw, &Caps::remote("s3", "S3", false)).unwrap();
        assert_eq!(eff.cache_mode, "writes");
        assert_eq!(eff.cache_max_size, 4 << 30);
        assert_eq!(eff.cache_max_age_ms, 3_600_000);
        assert_eq!(eff.read_ahead, 64 << 20);
        assert_eq!(eff.read_chunk_size, 1 << 20);
        assert_eq!(eff.read_chunk_size_limit, 8 << 20);
        assert_eq!(eff.buffer_size, 0);
        assert_eq!(eff.dir_cache_time_ms, 0);
        assert_eq!(eff.attr_timeout_ms, 0);
        assert_eq!(eff.volname, "MyCloud");
        assert!(eff.read_only);

        // Explicit cache mode / zero values on a local profile.
        let eff = resolve(&RawOptions { cache_mode: Some("full".into()), cache_max_size: Some("0".into()), read_ahead: Some("0".into()), read_chunk_size: Some("64Ki".into()), cache_dir: Some("D:/c".into()), ..Default::default() }, &Caps::local("local", "local", false)).unwrap();
        assert_eq!(eff.cache_mode, "full");
        assert_eq!(eff.cache_max_size, 0);
        assert_eq!(eff.read_ahead, 0);
        assert_eq!(eff.read_chunk_size, 64 << 10);
        assert_eq!(eff.cache_dir, "D:/c");
    }

    #[test]
    fn rejects_invalid_combinations() {
        let cloud = Caps::remote("s3", "S3", false);
        assert!(resolve(&RawOptions { cache_mode: Some("bogus".into()), ..Default::default() }, &cloud).is_err());
        assert!(resolve(&RawOptions { read_chunk_size: Some("0".into()), default_cache_dir: "C:/c".into(), ..Default::default() }, &cloud).is_err());
        assert!(resolve(&RawOptions { read_chunk_size: Some("8Mi".into()), read_chunk_size_limit: Some("4Mi".into()), default_cache_dir: "C:/c".into(), ..Default::default() }, &cloud).is_err());
        assert!(resolve(&RawOptions { cache_mode: Some("full".into()), cache_dir: Some(" ".into()), ..Default::default() }, &cloud).is_err());
        let streaming = Caps { range_reads: false, ..Caps::remote("legacy", "legacy", false) };
        assert!(resolve(&RawOptions { cache_mode: Some("off".into()), ..Default::default() }, &streaming).is_err());
    }

    #[test]
    fn readonly_backend_forces_readonly() {
        let eff = resolve(&RawOptions { default_cache_dir: "C:/c".into(), ..Default::default() }, &Caps::local("local", "local", true)).unwrap();
        assert!(eff.read_only);
    }
}
