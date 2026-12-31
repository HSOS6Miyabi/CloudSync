//! Shared dynamic transparent preprocessor helper across all storage drivers
//! (WPS 365, OneDrive, Google Drive, Direct WebDAV/S3/FTP/FTPS/SFTP, Serve).
//!
//! Uses `cloudsync_transfer_io::file` (IOCP overlapped I/O on Windows) and never
//! locks an existing workspace against switching compression/encryption rules.
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::path::Path;
use wps365_sdk::transform::TransformPolicyV2;

pub(crate) struct WorkspaceTransforms {
    policy: TransformPolicyV2,
}

impl WorkspaceTransforms {
    /// Load a workspace transform policy from storage `options` and `credentials`.
    /// Returns `Ok(None)` when no transform option and no crypt key are configured.
    pub(crate) fn from_config(
        options: &BTreeMap<String, String>,
        credentials: &BTreeMap<String, String>,
    ) -> Result<Option<Self>> {
        let has_any_setting = options.keys().any(|k| {
            matches!(
                k.as_str(),
                "transform_encrypt"
                    | "transform_compress"
                    | "transform_compress_level"
                    | "transform_rules"
                    | "transform_write_levels"
                    | "transform_crypt_password"
                    | "transform_crypt_password2"
            )
        }) || credentials.keys().any(|k| {
            matches!(k.as_str(), "transform_crypt_password" | "transform_crypt_password2")
        });
        if !has_any_setting {
            return Ok(None);
        }
        let policy = TransformPolicyV2::from_options(options, credentials)
            .context("load workspace transform policy")?;
        if !policy.any_active() && !policy.has_crypt_key() {
            return Ok(None);
        }
        Ok(Some(Self { policy }))
    }

    pub(crate) fn policy(&self) -> &TransformPolicyV2 {
        &self.policy
    }

    pub(crate) fn any_active(&self) -> bool {
        self.policy.any_active()
    }

    pub(crate) fn crypt_key_fingerprint(&self) -> Option<String> {
        self.policy.crypt_key_fingerprint()
    }

    pub(crate) fn active_for_path(&self, relative_path: &str) -> Result<bool> {
        Ok(self.policy.resolve(relative_path)?.active())
    }

    /// Encode `src` into a temporary file inside `work` according to the current
    /// policy for `relative_path`. Returns `Ok(None)` when the path is plaintext.
    pub(crate) fn encode_for_path(
        &self,
        relative_path: &str,
        src: &Path,
        work: &Path,
    ) -> Result<Option<(tempfile::NamedTempFile, u64, &'static str)>> {
        let eff = self.policy.resolve(relative_path)?;
        if !eff.active() {
            return Ok(None);
        }
        let tx = self
            .policy
            .transform_for_path(relative_path)?
            .context("active transform encoder missing")?;
        let (staged, size) = tx.encode_to_temp(src, work)?;
        Ok(Some((staged, size, eff.codec_tag())))
    }

    /// Decode `src` into `dst` using the recorded codec tag when known, or
    /// magic-byte auto-detection for legacy/untagged objects.
    pub(crate) fn decode_to_file(
        &self,
        relative_path: &str,
        recorded_codec: Option<&str>,
        src: &Path,
        dst: &Path,
    ) -> Result<(u64, &'static str)> {
        self.policy
            .decode_auto_file(Some(relative_path), recorded_codec, src, dst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn dynamic_mixed_codecs_roundtrip_safely() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let plain_src = dir.path().join("plain.txt");
        fs::write(&plain_src, b"hello plaintext world across dynamic toggle")?;

        // Phase 1: enabled (zstd + crypt)
        let on_opts = BTreeMap::from([
            ("transform_compress".into(), "zstd".into()),
            ("transform_encrypt".into(), "true".into()),
            ("transform_crypt_password".into(), "unit-test-passphrase-1234".into()),
        ]);
        let tx_on = WorkspaceTransforms::from_config(&on_opts, &BTreeMap::new())?.unwrap();
        let (enc_stage, enc_size, codec) = tx_on
            .encode_for_path("docs/a.txt", &plain_src, dir.path())?
            .unwrap();
        assert_eq!(codec, "zstd+crypt");
        assert!(enc_size > 0);
        let enc_wire = dir.path().join("a.wire");
        enc_stage.persist(&enc_wire)?;

        // Phase 2: toggled OFF (key kept in config so old files stay readable)
        let off_opts = BTreeMap::from([
            ("transform_compress".into(), "off".into()),
            ("transform_encrypt".into(), "false".into()),
            ("transform_crypt_password".into(), "unit-test-passphrase-1234".into()),
        ]);
        let tx_off = WorkspaceTransforms::from_config(&off_opts, &BTreeMap::new())?.unwrap();
        assert!(!tx_off.any_active());
        assert!(tx_off.encode_for_path("docs/b.txt", &plain_src, dir.path())?.is_none());

        // Old encrypted+compressed file STILL decodes cleanly with explicit codec!
        let dec_a = dir.path().join("a.decoded");
        let (len_a, got_a) = tx_off.decode_to_file("docs/a.txt", Some("zstd+crypt"), &enc_wire, &dec_a)?;
        assert_eq!(got_a, "zstd+crypt");
        assert_eq!(len_a as usize, fs::read(&plain_src)?.len());
        assert_eq!(fs::read(&dec_a)?, fs::read(&plain_src)?);

        // Old plaintext file STILL reads cleanly when transforms are turned ON (auto-detect)!
        let dec_plain = dir.path().join("plain.decoded");
        let (_, got_plain) = tx_on.decode_to_file("docs/legacy.txt", None, &plain_src, &dec_plain)?;
        assert_eq!(got_plain, "plain");
        assert_eq!(fs::read(&dec_plain)?, fs::read(&plain_src)?);

        Ok(())
    }
}
