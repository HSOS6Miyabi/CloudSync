//! Transparent directory-name and filename encryption/decryption compatible with
//! `rclone crypt` (`backend/crypt`) and OpenList `drivers/crypt`.
//!
//! Supported modes (`scrypt(password, salt, N=16384, r=8, p=1, dkLen=80)` where
//! bytes `32..64` form the AES-256 name key and bytes `64..80` form the 16-byte
//! Halevi-Rogaway EME tweak):
//! - [`NameEncryptionMode::Standard`] with [`NameEncoding::Base32`] (`rclone` default:
//!   lowercase unpadded RFC 4648 `base32hex`), [`NameEncoding::Base64`] (`OpenList`
//!   default: unpadded URL-safe Base64), or [`NameEncoding::Base32768`] (`SafeEncoding`);
//! - [`NameEncryptionMode::Obfuscate`] (`<0..255>.<rotated_runes>` with `!` quoting);
//! - [`NameEncryptionMode::Auto`] for UI folder-selection display: tries `Standard`
//!   (`Base32`, `Base64`, `Base32768`) then `Obfuscate` with canonical round-trip and
//!   UTF-8 / control-character validation, allowing lossy fallback to raw names on
//!   unencrypted sibling folders or wrong keys.

use super::RCLONE_DEFAULT_SALT;
use aes::cipher::{generic_array::GenericArray, BlockDecrypt, BlockEncrypt, KeyInit};
use aes::Aes256;
use anyhow::{bail, ensure, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fmt;
use zeroize::Zeroize;

const EME_MAX_BLOCKS: usize = 128; // 2048 bytes max per segment (matches rclone)
const BASE32_HEX_LOWER: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";

#[rustfmt::skip]
const SAFE_BASE32768_SORTED: [u16; 1028] = [
    0x0180, 0x0240, 0x0260, 0x0280, 0x04A0, 0x0500, 0x0680, 0x06A0, 0x0760, 0x0780, 0x07C0, 0x1000, 0x10A0, 0x1100, 0x1120, 0x1140,
    0x1180, 0x11E0, 0x1200, 0x1220, 0x1260, 0x12E0, 0x1320, 0x13A0, 0x13C0, 0x1420, 0x1440, 0x1460, 0x1480, 0x14A0, 0x14C0, 0x14E0,
    0x1500, 0x1520, 0x1540, 0x1560, 0x1580, 0x15A0, 0x15C0, 0x15E0, 0x1600, 0x1620, 0x1640, 0x16A0, 0x16C0, 0x1780, 0x1820, 0x1840,
    0x18C0, 0x1980, 0x19E0, 0x1A20, 0x1BC0, 0x1C00, 0x1D00, 0x21E0, 0x22C0, 0x2340, 0x2360, 0x2380, 0x23A0, 0x23C0, 0x2400, 0x2500,
    0x2520, 0x2540, 0x2560, 0x2580, 0x25A0, 0x25C0, 0x25E0, 0x2600, 0x2620, 0x2640, 0x2660, 0x2680, 0x26A0, 0x26C0, 0x26E0, 0x2700,
    0x2720, 0x2740, 0x2780, 0x27A0, 0x2800, 0x2820, 0x2840, 0x2860, 0x2880, 0x28A0, 0x28C0, 0x28E0, 0x2900, 0x2920, 0x2940, 0x2960,
    0x29A0, 0x2A20, 0x2A40, 0x2A80, 0x2AA0, 0x2AE0, 0x2B00, 0x2B20, 0x2B40, 0x2C00, 0x2C80, 0x2CA0, 0x2CC0, 0x2D00, 0x2D40, 0x2EA0,
    0x2EC0, 0x31C0, 0x3400, 0x3420, 0x3440, 0x3460, 0x3480, 0x34A0, 0x34C0, 0x34E0, 0x3500, 0x3520, 0x3540, 0x3560, 0x3580, 0x35A0,
    0x35C0, 0x35E0, 0x3600, 0x3620, 0x3640, 0x3660, 0x3680, 0x36A0, 0x36C0, 0x36E0, 0x3700, 0x3720, 0x3740, 0x3760, 0x3780, 0x37A0,
    0x37C0, 0x37E0, 0x3800, 0x3820, 0x3840, 0x3860, 0x3880, 0x38A0, 0x38C0, 0x38E0, 0x3900, 0x3920, 0x3940, 0x3960, 0x3980, 0x39A0,
    0x39C0, 0x39E0, 0x3A00, 0x3A20, 0x3A40, 0x3A60, 0x3A80, 0x3AA0, 0x3AC0, 0x3AE0, 0x3B00, 0x3B20, 0x3B40, 0x3B60, 0x3B80, 0x3BA0,
    0x3BC0, 0x3BE0, 0x3C00, 0x3C20, 0x3C40, 0x3C60, 0x3C80, 0x3CA0, 0x3CC0, 0x3CE0, 0x3D00, 0x3D20, 0x3D40, 0x3D60, 0x3D80, 0x3DA0,
    0x3DC0, 0x3DE0, 0x3E00, 0x3E20, 0x3E40, 0x3E60, 0x3E80, 0x3EA0, 0x3EC0, 0x3EE0, 0x3F00, 0x3F20, 0x3F40, 0x3F60, 0x3F80, 0x3FA0,
    0x3FC0, 0x3FE0, 0x4000, 0x4020, 0x4040, 0x4060, 0x4080, 0x40A0, 0x40C0, 0x40E0, 0x4100, 0x4120, 0x4140, 0x4160, 0x4180, 0x41A0,
    0x41C0, 0x41E0, 0x4200, 0x4220, 0x4240, 0x4260, 0x4280, 0x42A0, 0x42C0, 0x42E0, 0x4300, 0x4320, 0x4340, 0x4360, 0x4380, 0x43A0,
    0x43C0, 0x43E0, 0x4400, 0x4420, 0x4440, 0x4460, 0x4480, 0x44A0, 0x44C0, 0x44E0, 0x4500, 0x4520, 0x4540, 0x4560, 0x4580, 0x45A0,
    0x45C0, 0x45E0, 0x4600, 0x4620, 0x4640, 0x4660, 0x4680, 0x46A0, 0x46C0, 0x46E0, 0x4700, 0x4720, 0x4740, 0x4760, 0x4780, 0x47A0,
    0x47C0, 0x47E0, 0x4800, 0x4820, 0x4840, 0x4860, 0x4880, 0x48A0, 0x48C0, 0x48E0, 0x4900, 0x4920, 0x4940, 0x4960, 0x4980, 0x49A0,
    0x49C0, 0x49E0, 0x4A00, 0x4A20, 0x4A40, 0x4A60, 0x4A80, 0x4AA0, 0x4AC0, 0x4AE0, 0x4B00, 0x4B20, 0x4B40, 0x4B60, 0x4B80, 0x4BA0,
    0x4BC0, 0x4BE0, 0x4C00, 0x4C20, 0x4C40, 0x4C60, 0x4C80, 0x4CA0, 0x4CC0, 0x4CE0, 0x4D00, 0x4D20, 0x4D40, 0x4D60, 0x4D80, 0x4DC0,
    0x4DE0, 0x4E00, 0x4E20, 0x4E40, 0x4E60, 0x4E80, 0x4EA0, 0x4EC0, 0x4EE0, 0x4F00, 0x4F20, 0x4F40, 0x4F60, 0x4F80, 0x4FA0, 0x4FC0,
    0x4FE0, 0x5000, 0x5020, 0x5040, 0x5060, 0x5080, 0x50A0, 0x50C0, 0x50E0, 0x5100, 0x5120, 0x5140, 0x5160, 0x5180, 0x51A0, 0x51C0,
    0x51E0, 0x5200, 0x5220, 0x5240, 0x5260, 0x5280, 0x52A0, 0x52C0, 0x52E0, 0x5300, 0x5320, 0x5340, 0x5360, 0x5380, 0x53A0, 0x53C0,
    0x53E0, 0x5400, 0x5420, 0x5440, 0x5460, 0x5480, 0x54A0, 0x54C0, 0x54E0, 0x5500, 0x5520, 0x5540, 0x5560, 0x5580, 0x55A0, 0x55C0,
    0x55E0, 0x5600, 0x5620, 0x5640, 0x5660, 0x5680, 0x56A0, 0x56C0, 0x56E0, 0x5700, 0x5720, 0x5740, 0x5760, 0x5780, 0x57A0, 0x57C0,
    0x57E0, 0x5800, 0x5820, 0x5840, 0x5860, 0x5880, 0x58A0, 0x58C0, 0x58E0, 0x5900, 0x5920, 0x5940, 0x5960, 0x5980, 0x59A0, 0x59C0,
    0x59E0, 0x5A00, 0x5A20, 0x5A40, 0x5A60, 0x5A80, 0x5AA0, 0x5AC0, 0x5AE0, 0x5B00, 0x5B20, 0x5B40, 0x5B60, 0x5B80, 0x5BA0, 0x5BC0,
    0x5BE0, 0x5C00, 0x5C20, 0x5C40, 0x5C60, 0x5C80, 0x5CA0, 0x5CC0, 0x5CE0, 0x5D00, 0x5D20, 0x5D40, 0x5D60, 0x5D80, 0x5DA0, 0x5DC0,
    0x5DE0, 0x5E00, 0x5E20, 0x5E40, 0x5E60, 0x5E80, 0x5EA0, 0x5EC0, 0x5EE0, 0x5F00, 0x5F20, 0x5F40, 0x5F60, 0x5F80, 0x5FA0, 0x5FC0,
    0x5FE0, 0x6000, 0x6020, 0x6040, 0x6060, 0x6080, 0x60A0, 0x60C0, 0x60E0, 0x6100, 0x6120, 0x6140, 0x6160, 0x6180, 0x61A0, 0x61C0,
    0x61E0, 0x6200, 0x6220, 0x6240, 0x6260, 0x6280, 0x62A0, 0x62C0, 0x62E0, 0x6300, 0x6320, 0x6340, 0x6360, 0x6380, 0x63A0, 0x63C0,
    0x63E0, 0x6400, 0x6420, 0x6440, 0x6460, 0x6480, 0x64A0, 0x64C0, 0x64E0, 0x6500, 0x6520, 0x6540, 0x6560, 0x6580, 0x65A0, 0x65C0,
    0x65E0, 0x6600, 0x6620, 0x6640, 0x6660, 0x6680, 0x66A0, 0x66C0, 0x66E0, 0x6700, 0x6720, 0x6740, 0x6760, 0x6780, 0x67A0, 0x67C0,
    0x67E0, 0x6800, 0x6820, 0x6840, 0x6860, 0x6880, 0x68A0, 0x68C0, 0x68E0, 0x6900, 0x6920, 0x6940, 0x6960, 0x6980, 0x69A0, 0x69C0,
    0x69E0, 0x6A00, 0x6A20, 0x6A40, 0x6A60, 0x6A80, 0x6AA0, 0x6AC0, 0x6AE0, 0x6B00, 0x6B20, 0x6B40, 0x6B60, 0x6B80, 0x6BA0, 0x6BC0,
    0x6BE0, 0x6C00, 0x6C20, 0x6C40, 0x6C60, 0x6C80, 0x6CA0, 0x6CC0, 0x6CE0, 0x6D00, 0x6D20, 0x6D40, 0x6D60, 0x6D80, 0x6DA0, 0x6DC0,
    0x6DE0, 0x6E00, 0x6E20, 0x6E40, 0x6E60, 0x6E80, 0x6EA0, 0x6EC0, 0x6EE0, 0x6F00, 0x6F20, 0x6F40, 0x6F60, 0x6F80, 0x6FA0, 0x6FC0,
    0x6FE0, 0x7000, 0x7020, 0x7040, 0x7060, 0x7080, 0x70A0, 0x70C0, 0x70E0, 0x7100, 0x7120, 0x7140, 0x7160, 0x7180, 0x71A0, 0x71C0,
    0x71E0, 0x7200, 0x7220, 0x7240, 0x7260, 0x7280, 0x72A0, 0x72C0, 0x72E0, 0x7300, 0x7320, 0x7340, 0x7360, 0x7380, 0x73A0, 0x73C0,
    0x73E0, 0x7400, 0x7420, 0x7440, 0x7460, 0x7480, 0x74A0, 0x74C0, 0x74E0, 0x7500, 0x7520, 0x7540, 0x7560, 0x7580, 0x75A0, 0x75C0,
    0x75E0, 0x7600, 0x7620, 0x7640, 0x7660, 0x7680, 0x76A0, 0x76C0, 0x76E0, 0x7700, 0x7720, 0x7740, 0x7760, 0x7780, 0x77A0, 0x77C0,
    0x77E0, 0x7800, 0x7820, 0x7840, 0x7860, 0x7880, 0x78A0, 0x78C0, 0x78E0, 0x7900, 0x7920, 0x7940, 0x7960, 0x7980, 0x79A0, 0x79C0,
    0x79E0, 0x7A00, 0x7A20, 0x7A40, 0x7A60, 0x7A80, 0x7AA0, 0x7AC0, 0x7AE0, 0x7B00, 0x7B20, 0x7B40, 0x7B60, 0x7B80, 0x7BA0, 0x7BC0,
    0x7BE0, 0x7C00, 0x7C20, 0x7C40, 0x7C60, 0x7C80, 0x7CA0, 0x7CC0, 0x7CE0, 0x7D00, 0x7D20, 0x7D40, 0x7D60, 0x7D80, 0x7DA0, 0x7DC0,
    0x7DE0, 0x7E00, 0x7E20, 0x7E40, 0x7E60, 0x7E80, 0x7EA0, 0x7EC0, 0x7EE0, 0x7F00, 0x7F20, 0x7F40, 0x7F60, 0x7F80, 0x7FA0, 0x7FC0,
    0x7FE0, 0x8000, 0x8020, 0x8040, 0x8060, 0x8080, 0x80A0, 0x80C0, 0x80E0, 0x8100, 0x8120, 0x8140, 0x8160, 0x8180, 0x81A0, 0x81C0,
    0x81E0, 0x8200, 0x8220, 0x8240, 0x8260, 0x8280, 0x82A0, 0x82C0, 0x82E0, 0x8300, 0x8320, 0x8340, 0x8360, 0x8380, 0x83A0, 0x83C0,
    0x83E0, 0x8400, 0x8420, 0x8440, 0x8460, 0x8480, 0x84A0, 0x84C0, 0x84E0, 0x8500, 0x8520, 0x8540, 0x8560, 0x8580, 0x85A0, 0x85C0,
    0x85E0, 0x8600, 0x8620, 0x8640, 0x8660, 0x8680, 0x86A0, 0x86C0, 0x86E0, 0x8700, 0x8720, 0x8740, 0x8760, 0x8780, 0x87A0, 0x87C0,
    0x87E0, 0x8800, 0x8820, 0x8840, 0x8860, 0x8880, 0x88A0, 0x88C0, 0x88E0, 0x8900, 0x8920, 0x8940, 0x8960, 0x8980, 0x89A0, 0x89C0,
    0x89E0, 0x8A00, 0x8A20, 0x8A40, 0x8A60, 0x8A80, 0x8AA0, 0x8AC0, 0x8AE0, 0x8B00, 0x8B20, 0x8B40, 0x8B60, 0x8B80, 0x8BA0, 0x8BC0,
    0x8BE0, 0x8C00, 0x8C20, 0x8C40, 0x8C60, 0x8C80, 0x8CA0, 0x8CC0, 0x8CE0, 0x8D00, 0x8D20, 0x8D40, 0x8D60, 0x8D80, 0x8DA0, 0x8DC0,
    0x8DE0, 0x8E00, 0x8E20, 0x8E40, 0x8E60, 0x8E80, 0x8EA0, 0x8EC0, 0x8EE0, 0x8F00, 0x8F20, 0x8F40, 0x8F60, 0x8F80, 0x8FA0, 0x8FC0,
    0x8FE0, 0x9000, 0x9020, 0x9040, 0x9060, 0x9080, 0x90A0, 0x90C0, 0x90E0, 0x9100, 0x9120, 0x9140, 0x9160, 0x9180, 0x91A0, 0x91C0,
    0x91E0, 0x9200, 0x9220, 0x9240, 0x9260, 0x9280, 0x92A0, 0x92C0, 0x92E0, 0x9300, 0x9320, 0x9340, 0x9360, 0x9380, 0x93A0, 0x93C0,
    0x93E0, 0x9400, 0x9420, 0x9440, 0x9460, 0x9480, 0x94A0, 0x94C0, 0x94E0, 0x9500, 0x9520, 0x9540, 0x9560, 0x9580, 0x95A0, 0x95C0,
    0x95E0, 0x9600, 0x9620, 0x9640, 0x9660, 0x9680, 0x96A0, 0x96C0, 0x96E0, 0x9700, 0x9720, 0x9740, 0x9760, 0x9780, 0x97A0, 0x97C0,
    0x97E0, 0x9800, 0x9820, 0x9840, 0x9860, 0x9880, 0x98A0, 0x98C0, 0x98E0, 0x9900, 0x9920, 0x9940, 0x9960, 0x9980, 0x99A0, 0x99C0,
    0x99E0, 0x9A00, 0x9A20, 0x9A40, 0x9A60, 0x9A80, 0x9AA0, 0x9AC0, 0x9AE0, 0x9B00, 0x9B20, 0x9B40, 0x9B60, 0x9B80, 0x9BA0, 0x9BC0,
    0x9BE0, 0x9C00, 0x9C20, 0x9C40, 0x9C60, 0x9C80, 0x9CA0, 0x9CC0, 0x9CE0, 0x9D00, 0x9D20, 0x9D40, 0x9D60, 0x9D80, 0x9DA0, 0x9DC0,
    0x9DE0, 0x9E00, 0x9E20, 0x9E40, 0x9E60, 0x9E80, 0x9EA0, 0x9EC0, 0x9EE0, 0x9F00, 0x9F20, 0x9F40, 0x9F60, 0x9F80, 0x9FA0, 0xA000,
    0xA020, 0xA040, 0xA060, 0xA080, 0xA0A0, 0xA0C0, 0xA0E0, 0xA100, 0xA120, 0xA140, 0xA160, 0xA180, 0xA1A0, 0xA1C0, 0xA1E0, 0xA200,
    0xA220, 0xA240, 0xA260, 0xA280, 0xA2A0, 0xA2C0, 0xA2E0, 0xA300, 0xA320, 0xA340, 0xA360, 0xA380, 0xA3A0, 0xA3C0, 0xA3E0, 0xA400,
    0xA420, 0xA440, 0xA460, 0xA4A0, 0xA500, 0xA520, 0xA540, 0xA560, 0xA580, 0xA5A0, 0xA5C0, 0xA5E0, 0xA640, 0xA6A0, 0xA6C0, 0xA700,
    0xA720, 0xA740, 0xA780, 0xA840,
];

/// Filename / directory-name encryption mode (`rclone` / `OpenList` `filename_encryption`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameEncryptionMode {
    /// Leave names unchanged.
    Off,
    /// Halevi-Rogaway EME-AES-256 + PKCS#7 + `NameEncoding`.
    Standard,
    /// Key-seeded rune rotation (`<sum_mod_256>.<rotated>`).
    Obfuscate,
    /// Try `Standard` (`Base32`, `Base64`, `Base32768`) then `Obfuscate` with round-trip verification.
    #[default]
    Auto,
}

impl NameEncryptionMode {
    /// Parse a mode string (`auto`, `off`, `standard`, `obfuscate`, or combined UI tags
    /// `standard_base32`, `standard_base64`, `standard_base32768`).
    pub fn parse_mode_and_encoding(spec: &str) -> Result<(Self, NameEncoding)> {
        match spec.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Ok((Self::Auto, NameEncoding::Base32)),
            "off" | "none" => Ok((Self::Off, NameEncoding::Base32)),
            "standard" | "standard_base32" | "base32" => Ok((Self::Standard, NameEncoding::Base32)),
            "standard_base64" | "base64" => Ok((Self::Standard, NameEncoding::Base64)),
            "standard_base32768" | "base32768" => Ok((Self::Standard, NameEncoding::Base32768)),
            "obfuscate" | "obfuscated" => Ok((Self::Obfuscate, NameEncoding::Base32)),
            other => bail!("unsupported transparent name encryption mode: {other:?}"),
        }
    }
}

/// Wire text encoding for [`NameEncryptionMode::Standard`] (`rclone` / `OpenList` `filename_encoding`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NameEncoding {
    /// Lowercase unpadded RFC 4648 `base32hex` (`0-9a-v`, `rclone` default).
    #[default]
    Base32,
    /// Unpadded URL-safe Base64 (`[A-Za-z0-9_-]`, `OpenList` default).
    Base64,
    /// BMP Unicode radix-32768 `SafeEncoding` (`rclone` / `OpenList` `base32768`).
    Base32768,
}

const fn build_safe_base32768_decode_map() -> [u16; 2048] {
    let mut map = [0xFFFDu16; 2048];
    let mut i = 0usize;
    while i < 1024 {
        let lead = SAFE_BASE32768_SORTED[4 + i];
        map[(lead >> 5) as usize] = (i as u16) << 5;
        i += 1;
    }
    let mut j = 0usize;
    while j < 4 {
        let lead = SAFE_BASE32768_SORTED[j];
        map[(lead >> 5) as usize] = (j as u16) << 5;
        j += 1;
    }
    map
}

const SAFE_BASE32768_DECODE_MAP: [u16; 2048] = build_safe_base32768_decode_map();

/// Derived `rclone` / `OpenList` directory-name and filename cipher.
///
/// Key material is zeroized when dropped and redacted in `Debug`.
#[derive(Clone)]
pub struct RcloneNameCipher {
    name_key: [u8; 32],
    name_tweak: [u8; 16],
    aes: Aes256,
    eme_l0: [u8; 16],
    key_sum: u32,
}

impl Drop for RcloneNameCipher {
    fn drop(&mut self) {
        self.name_key.zeroize();
        self.name_tweak.zeroize();
        self.eme_l0.zeroize();
        self.key_sum.zeroize();
    }
}

impl fmt::Debug for RcloneNameCipher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RcloneNameCipher")
            .field("key", &"<redacted>")
            .finish()
    }
}

fn valid_decrypted_segment(s: &str) -> bool {
    if s.is_empty() || s == "." || s == ".." {
        return false;
    }
    for ch in s.chars() {
        let cp = ch as u32;
        if ch == '/' || ch == '\\' || cp < 0x20 || (0x7F..=0x9F).contains(&cp) {
            return false;
        }
    }
    true
}

fn encode_base32hex_lower(src: &[u8]) -> String {
    if src.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((src.len() * 8 + 4) / 5);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &b in src {
        buffer = (buffer << 8) | (b as u32);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            let idx = ((buffer >> bits) & 0x1F) as usize;
            out.push(BASE32_HEX_LOWER[idx] as char);
        }
    }
    if bits > 0 {
        let idx = ((buffer << (5 - bits)) & 0x1F) as usize;
        out.push(BASE32_HEX_LOWER[idx] as char);
    }
    out
}

fn decode_base32hex_ci(s: &str) -> Result<Vec<u8>> {
    ensure!(!s.is_empty() && !s.ends_with('='), "invalid base32hex segment");
    if matches!(s.len() % 8, 1 | 3 | 6) {
        bail!("invalid base32hex length");
    }
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for b in s.bytes() {
        let val: u32 = match b {
            b'0'..=b'9' => (b - b'0') as u32,
            b'a'..=b'v' => (b - b'a' + 10) as u32,
            b'A'..=b'V' => (b - b'A' + 10) as u32,
            _ => bail!("invalid base32hex character"),
        };
        buffer = (buffer << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buffer >> bits) & 0xFF) as u8);
        }
    }
    if bits > 0 && (buffer & ((1u32 << bits) - 1)) != 0 {
        bail!("non-zero trailing base32hex padding bits");
    }
    ensure!(
        encode_base32hex_lower(&out) == s.to_ascii_lowercase(),
        "non-canonical base32hex encoding"
    );
    Ok(out)
}

fn encode_base64url_nopad(src: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(src)
}

fn decode_base64url_nopad(s: &str) -> Result<Vec<u8>> {
    ensure!(!s.is_empty() && !s.ends_with('='), "invalid base64url segment");
    let out = URL_SAFE_NO_PAD
        .decode(s.as_bytes())
        .context("invalid base64url encoding")?;
    ensure!(
        encode_base64url_nopad(&out) == s,
        "non-canonical base64url encoding"
    );
    Ok(out)
}

fn encode_base32768_safe(src: &[u8]) -> String {
    if src.is_empty() {
        return String::new();
    }
    let encode_b = &SAFE_BASE32768_SORTED[..4];
    let encode_a = &SAFE_BASE32768_SORTED[4..];
    let mut u16_out = Vec::with_capacity((8 * src.len() + 14) / 15);
    let mut left: u8 = 0;
    let mut leftn: u8 = 0;
    let mut slice = src;
    while !slice.is_empty() {
        let mut chunk: u16 = (left as u16) << (15 - leftn);
        chunk |= (slice[0] as u16) << (7 - leftn);
        if leftn < 7 && slice.len() > 1 {
            chunk |= (slice[1] as u16) >> (1 + leftn);
            left = slice[1] & ((1u8 << (1 + leftn)) - 1);
            leftn += 1;
            slice = &slice[2..];
        } else {
            chunk |= (1u16 << (7 - leftn)) - 1;
            left = 0;
            leftn = 0;
            slice = &slice[1..];
        }
        let c15 = chunk & 0x7FFF;
        let sym = encode_a[(c15 >> 5) as usize] | (c15 & 0x1F);
        u16_out.push(sym);
    }
    if leftn > 0 {
        left <<= 7 - leftn;
        left |= (1u8 << (7 - leftn)) - 1;
        let c7 = (left & 0x7F) as u16;
        let sym = encode_b[(c7 >> 5) as usize] | (c7 & 0x1F);
        u16_out.push(sym);
    }
    String::from_utf16(&u16_out).unwrap_or_default()
}

fn decode_base32768_safe(s: &str) -> Result<Vec<u8>> {
    ensure!(!s.is_empty(), "empty base32768 segment");
    if s.chars().any(|c| c == '\r' || c == '\n') {
        bail!("unexpected newline in folder name segment");
    }
    let splitter = SAFE_BASE32768_SORTED[4];
    let decode_map = &SAFE_BASE32768_DECODE_MAP;

    let units: Vec<u16> = s.encode_utf16().collect();
    let mut out = Vec::with_capacity(units.len() * 15 / 8 + 2);
    let mut left: u8 = 0;
    let mut leftn: u8 = 0;
    for (idx, &unit) in units.iter().enumerate() {
        let trailing = unit < splitter;
        let base = decode_map[(unit >> 5) as usize];
        ensure!(base != 0xFFFD, "illegal base32768 codepoint");
        let d = base | (unit & 0x1F);
        if trailing {
            ensure!(idx + 1 == units.len(), "trailing base32768 symbol before end");
            if leftn > 0 {
                out.push((left << (8 - leftn)) | ((d >> (leftn - 1)) as u8));
            }
            break;
        }
        if leftn > 0 {
            out.push((left << (8 - leftn)) | ((d >> (7 + leftn)) as u8));
            out.push((d >> (leftn - 1)) as u8);
            left = (d as u8) & ((1u8 << (leftn - 1)) - 1);
            leftn -= 1;
        } else {
            out.push((d >> 7) as u8);
            left = (d as u8) & 0x7F;
            leftn = 7;
        }
    }
    ensure!(
        encode_base32768_safe(&out) == s,
        "non-canonical base32768 encoding"
    );
    Ok(out)
}

fn mult_by_two(block: &mut [u8; 16]) {
    let carry_last = block[15] >> 7;
    let mut prev_msb = 0u8;
    for b in block.iter_mut() {
        let msb = *b >> 7;
        *b = (*b << 1).wrapping_add(prev_msb);
        prev_msb = msb;
    }
    if carry_last != 0 {
        block[0] ^= 0x87;
    }
}

fn xor_block(dst: &mut [u8; 16], src: &[u8; 16]) {
    for (d, &s) in dst.iter_mut().zip(src.iter()) {
        *d ^= s;
    }
}

fn aes_dir(cipher: &Aes256, block: &mut [u8; 16], encrypt: bool) {
    let ga = GenericArray::from_mut_slice(block);
    if encrypt {
        cipher.encrypt_block(ga);
    } else {
        cipher.decrypt_block(ga);
    }
}

fn eme_transform(
    cipher: &Aes256,
    eme_l0: &[u8; 16],
    tweak: &[u8; 16],
    input: &[u8],
    encrypt: bool,
) -> Result<Vec<u8>> {
    ensure!(
        !input.is_empty() && input.len() % 16 == 0 && input.len() / 16 <= EME_MAX_BLOCKS,
        "EME input must be 1..=128 AES blocks"
    );
    let m = input.len() / 16;
    let mut li = *eme_l0;
    let mut l_table = [[0u8; 16]; EME_MAX_BLOCKS];
    for slot in &mut l_table[..m] {
        mult_by_two(&mut li);
        *slot = li;
    }

    let mut blocks = [[0u8; 16]; EME_MAX_BLOCKS];
    for j in 0..m {
        blocks[j].copy_from_slice(&input[j * 16..(j + 1) * 16]);
        xor_block(&mut blocks[j], &l_table[j]);
        aes_dir(cipher, &mut blocks[j], encrypt);
    }

    let mut mp = blocks[0];
    xor_block(&mut mp, tweak);
    for b in blocks[..m].iter().skip(1) {
        xor_block(&mut mp, b);
    }

    let mut mc = mp;
    aes_dir(cipher, &mut mc, encrypt);

    let mut m_mask = mp;
    xor_block(&mut m_mask, &mc);
    for b in blocks[..m].iter_mut().skip(1) {
        mult_by_two(&mut m_mask);
        xor_block(b, &m_mask);
    }

    let mut ccc0 = mc;
    xor_block(&mut ccc0, tweak);
    for b in blocks[..m].iter().skip(1) {
        xor_block(&mut ccc0, b);
    }
    blocks[0] = ccc0;

    let mut out = Vec::with_capacity(input.len());
    for j in 0..m {
        aes_dir(cipher, &mut blocks[j], encrypt);
        xor_block(&mut blocks[j], &l_table[j]);
        out.extend_from_slice(&blocks[j]);
    }
    Ok(out)
}

fn pkcs7_pad(plain: &[u8]) -> Result<Vec<u8>> {
    let pad = 16 - (plain.len() % 16);
    let total = plain.len() + pad;
    ensure!(total <= EME_MAX_BLOCKS * 16, "segment too long for EME-AES-256");
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(plain);
    out.resize(total, pad as u8);
    Ok(out)
}

fn pkcs7_unpad(buf: &[u8]) -> Result<&[u8]> {
    ensure!(!buf.is_empty() && buf.len() % 16 == 0, "unaligned PKCS#7 buffer");
    let pad = *buf.last().context("empty PKCS#7 buffer")? as usize;
    ensure!((1..=16).contains(&pad) && pad <= buf.len(), "invalid PKCS#7 pad length");
    let start = buf.len() - pad;
    ensure!(
        buf[start..].iter().all(|&b| b as usize == pad),
        "invalid PKCS#7 padding bytes"
    );
    Ok(&buf[..start])
}

impl RcloneNameCipher {
    /// Derive the `rclone` / `OpenList` directory & filename cipher keys via `scrypt`.
    ///
    /// `password2` corresponds to `rclone` `password2` / `OpenList` `salt`; `None` or
    /// `Some("")` uses `RCLONE_DEFAULT_SALT`.
    pub fn new(password: &str, password2: Option<&str>) -> Result<Self> {
        ensure!(!password.is_empty(), "rclone crypt password must not be empty");
        let salt: &[u8] = match password2 {
            Some(s) if !s.is_empty() => s.as_bytes(),
            _ => &RCLONE_DEFAULT_SALT,
        };
        let params = scrypt::Params::new(14, 8, 1).context("invalid rclone scrypt parameters")?;
        let mut derived = zeroize::Zeroizing::new([0u8; 80]);
        scrypt::scrypt(password.as_bytes(), salt, &params, &mut derived[..])
            .context("derive rclone name cipher key")?;
        let mut name_key = [0u8; 32];
        let mut name_tweak = [0u8; 16];
        name_key.copy_from_slice(&derived[32..64]);
        name_tweak.copy_from_slice(&derived[64..80]);
        let aes = Aes256::new_from_slice(&name_key)
            .map_err(|_| anyhow::anyhow!("invalid AES-256 name key"))?;
        let mut eme_l0 = [0u8; 16];
        aes.encrypt_block(GenericArray::from_mut_slice(&mut eme_l0));
        let key_sum = name_key.iter().map(|&b| b as u32).sum();
        Ok(Self {
            name_key,
            name_tweak,
            aes,
            eme_l0,
            key_sum,
        })
    }

    fn key_sum(&self) -> u32 {
        self.key_sum
    }

    fn encrypt_standard(&self, plaintext: &str, encoding: NameEncoding) -> Result<String> {
        ensure!(valid_decrypted_segment(plaintext), "invalid plaintext path segment");
        let padded = pkcs7_pad(plaintext.as_bytes())?;
        let ct = eme_transform(&self.aes, &self.eme_l0, &self.name_tweak, &padded, true)?;
        Ok(match encoding {
            NameEncoding::Base32 => encode_base32hex_lower(&ct),
            NameEncoding::Base64 => encode_base64url_nopad(&ct),
            NameEncoding::Base32768 => encode_base32768_safe(&ct),
        })
    }

    fn decrypt_standard(&self, segment: &str, encoding: NameEncoding) -> Result<String> {
        let raw = match encoding {
            NameEncoding::Base32 => decode_base32hex_ci(segment)?,
            NameEncoding::Base64 => decode_base64url_nopad(segment)?,
            NameEncoding::Base32768 => decode_base32768_safe(segment)?,
        };
        ensure!(
            !raw.is_empty() && raw.len() % 16 == 0 && raw.len() <= EME_MAX_BLOCKS * 16,
            "invalid EME ciphertext length"
        );
        let mut padded = eme_transform(&self.aes, &self.eme_l0, &self.name_tweak, &raw, false)?;
        let result = (|| -> Result<String> {
            let plain_bytes = pkcs7_unpad(&padded)?;
            let plain = std::str::from_utf8(plain_bytes)
                .context("decrypted segment is not valid UTF-8")?
                .to_owned();
            ensure!(
                valid_decrypted_segment(&plain),
                "decrypted segment contains disallowed characters"
            );
            Ok(plain)
        })();
        padded.zeroize();
        result
    }

    fn obfuscate_segment(&self, plaintext: &str) -> Result<String> {
        ensure!(valid_decrypted_segment(plaintext), "invalid plaintext path segment");
        let mut dir: u32 = plaintext
            .chars()
            .fold(0u32, |acc, c| acc.wrapping_add(c as u32))
            % 256;
        let mut out = format!("{dir}.");
        dir = dir.wrapping_add(self.key_sum());
        for ch in plaintext.chars() {
            let cp = ch as u32;
            if ch == '!' {
                out.push_str("!!");
            } else if ('0'..='9').contains(&ch) {
                let thisdir = (dir % 9) + 1;
                let next = (b'0' as u32) + ((cp - (b'0' as u32) + thisdir) % 10);
                out.push(char::from_u32(next).context("invalid digit rotation")?);
            } else if ch.is_ascii_alphabetic() {
                let thisdir = (dir % 25) + 1;
                let mut pos = cp - (b'A' as u32);
                if pos >= 26 {
                    pos -= 6;
                }
                pos = (pos + thisdir) % 52;
                if pos >= 26 {
                    pos += 6;
                }
                out.push(char::from_u32((b'A' as u32) + pos).context("invalid alpha rotation")?);
            } else if (0xA0..=0xFF).contains(&cp) {
                let thisdir = (dir % 95) + 1;
                let next = 0xA0 + ((cp - 0xA0 + thisdir) % 96);
                out.push(char::from_u32(next).context("invalid latin1 rotation")?);
            } else if cp >= 0x100 {
                let thisdir = (dir % 127) + 1;
                let base = cp - (cp % 256);
                let next = base + ((cp - base + thisdir) % 256);
                if let Some(rotated) = char::from_u32(next) {
                    out.push(rotated);
                } else {
                    out.push('!');
                    out.push(ch);
                }
            } else {
                out.push(ch);
            }
        }
        Ok(out)
    }

    fn deobfuscate_segment(&self, ciphertext: &str, allow_bang_literal: bool) -> Result<String> {
        let (before, after) = ciphertext
            .split_once('.')
            .context("not an obfuscated segment")?;
        ensure!(!after.is_empty(), "empty obfuscated body");
        if before == "!" {
            ensure!(allow_bang_literal, "literal bang prefix disabled in auto mode");
            ensure!(valid_decrypted_segment(after), "invalid literal obfuscated segment");
            return Ok(after.to_owned());
        }
        ensure!(
            before == "0"
                || (!before.starts_with('0')
                    && before.len() <= 3
                    && before.bytes().all(|b| b.is_ascii_digit())),
            "non-canonical obfuscate prefix"
        );
        let num: u32 = before.parse().context("invalid obfuscate rotation prefix")?;
        ensure!(num <= 255, "obfuscate rotation prefix out of range");
        let dir = num.wrapping_add(self.key_sum());
        let mut out = String::with_capacity(after.len());
        let mut in_quote = false;
        for ch in after.chars() {
            let cp = ch as u32;
            if in_quote {
                out.push(ch);
                in_quote = false;
            } else if ch == '!' {
                in_quote = true;
            } else if ('0'..='9').contains(&ch) {
                let thisdir = (dir % 9) + 1;
                let offset = (cp + 10 - (b'0' as u32) - thisdir) % 10;
                out.push(char::from_u32((b'0' as u32) + offset).context("invalid digit")?);
            } else if ch.is_ascii_alphabetic() {
                let thisdir = (dir % 25) + 1;
                let mut pos = cp - (b'A' as u32);
                if pos >= 26 {
                    pos -= 6;
                }
                pos = (pos + 52 - thisdir) % 52;
                if pos >= 26 {
                    pos += 6;
                }
                out.push(char::from_u32((b'A' as u32) + pos).context("invalid alpha")?);
            } else if (0xA0..=0xFF).contains(&cp) {
                let thisdir = (dir % 95) + 1;
                let offset = (cp + 96 - 0xA0 - thisdir) % 96;
                out.push(char::from_u32(0xA0 + offset).context("invalid latin1")?);
            } else if cp >= 0x100 {
                let thisdir = (dir % 127) + 1;
                let base = cp - (cp % 256);
                let offset = (cp + 256 - base - thisdir) % 256;
                out.push(char::from_u32(base + offset).context("invalid unicode rune")?);
            } else {
                out.push(ch);
            }
        }
        ensure!(!in_quote, "dangling quote in obfuscated segment");
        ensure!(
            valid_decrypted_segment(&out),
            "deobfuscated segment contains disallowed characters"
        );
        ensure!(
            self.obfuscate_segment(&out)? == ciphertext,
            "obfuscate checksum mismatch"
        );
        Ok(out)
    }

    /// Encrypt a single directory or filename segment.
    pub fn encrypt_segment(
        &self,
        plaintext: &str,
        mode: NameEncryptionMode,
        encoding: NameEncoding,
    ) -> Result<String> {
        match mode {
            NameEncryptionMode::Off => Ok(plaintext.to_owned()),
            NameEncryptionMode::Standard | NameEncryptionMode::Auto => {
                self.encrypt_standard(plaintext, encoding)
            }
            NameEncryptionMode::Obfuscate => self.obfuscate_segment(plaintext),
        }
    }

    /// Decrypt a single directory or filename segment, returning an error when the segment
    /// is not validly encrypted under the supplied mode/key.
    pub fn decrypt_segment(
        &self,
        segment: &str,
        mode: NameEncryptionMode,
        encoding: NameEncoding,
    ) -> Result<String> {
        match mode {
            NameEncryptionMode::Off => Ok(segment.to_owned()),
            NameEncryptionMode::Standard => self.decrypt_standard(segment, encoding),
            NameEncryptionMode::Obfuscate => self.deobfuscate_segment(segment, true),
            NameEncryptionMode::Auto => {
                for enc in [
                    NameEncoding::Base32,
                    NameEncoding::Base64,
                    NameEncoding::Base32768,
                ] {
                    if let Ok(plain) = self.decrypt_standard(segment, enc) {
                        return Ok(plain);
                    }
                }
                self.deobfuscate_segment(segment, false)
            }
        }
    }

    /// Decrypt a single directory segment for UI display; returns `segment` verbatim when
    /// `mode == Off` or when the segment is unencrypted / encrypted with a different key.
    pub fn decrypt_segment_lossy(
        &self,
        segment: &str,
        mode: NameEncryptionMode,
        encoding: NameEncoding,
    ) -> String {
        self.decrypt_segment(segment, mode, encoding)
            .unwrap_or_else(|_| segment.to_owned())
    }

    /// Decrypt each `/`-separated segment of `path` independently for UI display, keeping
    /// any plaintext or undecryptable ancestor/child segment verbatim.
    pub fn decrypt_path_lossy(
        &self,
        path: &str,
        mode: NameEncryptionMode,
        encoding: NameEncoding,
    ) -> String {
        if path.is_empty() || mode == NameEncryptionMode::Off {
            return path.to_owned();
        }
        path.split('/')
            .map(|part| {
                if part.is_empty() {
                    String::new()
                } else {
                    self.decrypt_segment_lossy(part, mode, encoding)
                }
            })
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_rclone_v1_76_1_vectors_across_all_encodings_and_obfuscate() {
        let nosalt = RcloneNameCipher::new("my-secret-key-2026", None).unwrap();
        let salted = RcloneNameCipher::new("my-secret-key-2026", Some("my-optional-salt")).unwrap();

        // 1. Standard Base32 (rclone default, no salt)
        for (raw, expected) in [
            ("8td6i5qkrgo4n0qfl2iv5gj4uc", "Projects"),
            (
                "b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg",
                "科研财务2026",
            ),
            (
                "bi3rg1ttc5dd0782s00lre12oc7ofhechr6eb841nbidp6crdvcbqf24bk3cld7dnvnbh97uhrsnd33b9oamnm9o5ncmncgaicie2so",
                "VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma",
            ),
        ] {
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Standard, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Auto, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .encrypt_segment(expected, NameEncryptionMode::Standard, NameEncoding::Base32)
                    .unwrap(),
                raw
            );
        }

        // 2. Standard Base64 (OpenList default, custom salt)
        for (raw, expected) in [
            ("u9wnVQvW8GGe3njB2Usy0w", "Projects"),
            ("cqz0I-Ruq6HsutzYndslgSQZtx9_qbq4cSAljaJJil4", "科研财务2026"),
            (
                "5A-AoWRL_C4_3ydw9p1lmihgGhRcQH8VW2AsZO9eIzmjhZN3tXpYS5OBdHySAsiUzKraaHGeW3B3qJ1Jm6U0tQ",
                "VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma",
            ),
        ] {
            assert_eq!(
                salted
                    .decrypt_segment(raw, NameEncryptionMode::Standard, NameEncoding::Base64)
                    .unwrap(),
                expected
            );
            assert_eq!(
                salted
                    .decrypt_segment(raw, NameEncryptionMode::Auto, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                salted
                    .encrypt_segment(expected, NameEncryptionMode::Standard, NameEncoding::Base64)
                    .unwrap(),
                raw
            );
        }

        // 3. Standard Base32768 (SafeEncoding, no salt)
        for (raw, expected) in [
            ("䧭䂅郻楤艺攂牅棄ꂟ", "Projects"),
            ("半狜楡㑨㾸ꁝ凰搪艊隚箸⤽鋺彥昻薫薛ʟ", "科研财务2026"),
            (
                "咣鑡鸌㯭ဈ⦠ᐻ庂蟧衑忱錮卤⎋瀙㿛幌喯☫盌簇嵟菑䬾淜萃⺩螶蔩蜗夷塪濲庼ʟ",
                "VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma",
            ),
        ] {
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Standard, NameEncoding::Base32768)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Auto, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .encrypt_segment(
                        expected,
                        NameEncryptionMode::Standard,
                        NameEncoding::Base32768
                    )
                    .unwrap(),
                raw
            );
        }

        // 4. Obfuscate (no salt)
        for (raw, expected) in [
            ("74.kMJEzxON", "Projects"),
            ("114.礛硞赬勫8682", "科研财务2026"),
            (
                "7.ZivCPsrkIrgvCtxihHmvigxsvCReqi_9793_ EptleFixeKeqqe",
                "VeryLongEncryptedDirectoryName_2026_ AlphaBetaGamma",
            ),
        ] {
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Obfuscate, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .decrypt_segment(raw, NameEncryptionMode::Auto, NameEncoding::Base32)
                    .unwrap(),
                expected
            );
            assert_eq!(
                nosalt
                    .encrypt_segment(expected, NameEncryptionMode::Obfuscate, NameEncoding::Base32)
                    .unwrap(),
                raw
            );
        }
    }

    #[test]
    fn mixed_encrypted_and_plaintext_paths_preserve_plaintext_and_wrong_key_verbatim() {
        let cipher = RcloneNameCipher::new("my-secret-key-2026", None).unwrap();
        let wrong = RcloneNameCipher::new("wrong-secret-key", None).unwrap();

        let mixed = "PublicTeam/b7aj3sgo13h86boudtasgfeamvas1qlao2ptr4qe85furnqbnprg/1. Introduction/74.kMJEzxON";
        assert_eq!(
            cipher.decrypt_path_lossy(mixed, NameEncryptionMode::Auto, NameEncoding::Base32),
            "PublicTeam/科研财务2026/1. Introduction/Projects"
        );
        assert_eq!(
            wrong.decrypt_path_lossy(mixed, NameEncryptionMode::Auto, NameEncoding::Base32),
            mixed
        );
    }
}