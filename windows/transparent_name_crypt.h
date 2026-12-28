#pragma once
// Transparent directory-name and filename decryption for selective-sync folder pickers
// (Direct, WPS 365 setup/settings, and Managed dedicated selection settings).
//
// Byte-compatible with `rclone crypt` (`backend/crypt`) and OpenList `drivers/crypt`:
// - Key derivation: `scrypt(password, salt, N=16384, r=8, p=1, dkLen=80)` where
//   `salt` defaults to `RCLONE_DEFAULT_SALT` when empty; bytes `32..64` are the
//   AES-256 name key and bytes `64..80` are the 16-byte Halevi-Rogaway EME tweak.
// - Modes:
//   * `Mode::Auto` (default): tries `Standard` (`Base32`, `Base64`, `Base32768`)
//     then `Obfuscate` per segment with canonical round-trip + UTF-8/control-char checks.
//   * `Mode::StandardBase32`: EME-AES-256 + PKCS#7 + lowercase unpadded RFC 4648 `base32hex`.
//   * `Mode::StandardBase64`: EME-AES-256 + PKCS#7 + unpadded URL-safe Base64.
//   * `Mode::StandardBase32768`: EME-AES-256 + PKCS#7 + `base32768::SafeEncoding`.
//   * `Mode::Obfuscate`: `<0..255>.<rotated_runes>` with `!` quoting and checksum verification.
// - Fallback rule: when no key is provided (`password.empty()`), zero derivation runs and
//   raw folder names are returned verbatim. When a key is provided, unencrypted sibling
//   folders or unmatched segments fall back non-destructively to their original raw name.

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace transparent_name_crypt {

enum class Mode : int {
    Auto = 0,
    StandardBase32 = 1,
    StandardBase64 = 2,
    StandardBase32768 = 3,
    Obfuscate = 4,
};

inline constexpr wchar_t const* mode_wire_name(Mode m) noexcept {
    switch (m) {
        case Mode::StandardBase32: return L"standard_base32";
        case Mode::StandardBase64: return L"standard_base64";
        case Mode::StandardBase32768: return L"standard_base32768";
        case Mode::Obfuscate: return L"obfuscate";
        default: return L"auto";
    }
}

inline constexpr Mode mode_from_index(int index) noexcept {
    switch (index) {
        case 1: return Mode::StandardBase32;
        case 2: return Mode::StandardBase64;
        case 3: return Mode::StandardBase32768;
        case 4: return Mode::Obfuscate;
        default: return Mode::Auto;
    }
}

inline constexpr std::array<uint8_t, 16> rclone_default_salt = {
    0xA8, 0x0D, 0xF4, 0x3A, 0x8F, 0xBD, 0x03, 0x08,
    0xA7, 0xCA, 0xB8, 0x3E, 0x58, 0x1F, 0x86, 0xB1,
};

inline constexpr std::array<uint16_t, 1028> safe_base32768_sorted = {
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
};

inline void wipe_wstring(std::wstring& s) noexcept {
    if (!s.empty()) {
        SecureZeroMemory(s.data(), s.size() * sizeof(wchar_t));
        s.clear();
    }
}

inline void wipe_string(std::string& s) noexcept {
    if (!s.empty()) {
        SecureZeroMemory(s.data(), s.size());
        s.clear();
    }
}

namespace detail {

inline std::optional<std::string> wide_to_utf8(std::wstring_view w) {
    if (w.empty()) return std::string{};
    if (w.size() > 65536) return std::nullopt;
    int needed = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()),
        nullptr, 0, nullptr, nullptr);
    if (needed <= 0) return std::nullopt;
    std::string out(static_cast<size_t>(needed), '\0');
    int written = WideCharToMultiByte(
        CP_UTF8, WC_ERR_INVALID_CHARS, w.data(), static_cast<int>(w.size()),
        out.data(), needed, nullptr, nullptr);
    if (written != needed) {
        wipe_string(out);
        return std::nullopt;
    }
    return out;
}

inline std::optional<std::wstring> utf8_to_wide(std::string_view u) {
    if (u.empty()) return std::wstring{};
    if (u.size() > 65536) return std::nullopt;
    int needed = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, u.data(), static_cast<int>(u.size()),
        nullptr, 0);
    if (needed <= 0) return std::nullopt;
    std::wstring out(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, u.data(), static_cast<int>(u.size()),
        out.data(), needed);
    if (written != needed) {
        wipe_wstring(out);
        return std::nullopt;
    }
    return out;
}

inline std::optional<std::vector<uint32_t>> wide_to_codepoints(std::wstring_view w) {
    std::vector<uint32_t> cps;
    cps.reserve(w.size());
    for (size_t i = 0; i < w.size(); ++i) {
        uint32_t c = static_cast<uint16_t>(w[i]);
        if (c >= 0xD800 && c <= 0xDBFF) {
            if (i + 1 >= w.size()) return std::nullopt;
            uint32_t low = static_cast<uint16_t>(w[i + 1]);
            if (low < 0xDC00 || low > 0xDFFF) return std::nullopt;
            cps.push_back(0x10000u + ((c - 0xD800u) << 10) + (low - 0xDC00u));
            ++i;
        } else if (c >= 0xDC00 && c <= 0xDFFF) {
            return std::nullopt;
        } else {
            cps.push_back(c);
        }
    }
    return cps;
}

inline bool append_codepoint_wide(std::wstring& out, uint32_t cp) {
    if (cp > 0x10FFFFu || (cp >= 0xD800u && cp <= 0xDFFFu)) return false;
    if (cp <= 0xFFFFu) {
        out.push_back(static_cast<wchar_t>(cp));
    } else {
        uint32_t v = cp - 0x10000u;
        out.push_back(static_cast<wchar_t>(0xD800u + (v >> 10)));
        out.push_back(static_cast<wchar_t>(0xDC00u + (v & 0x3FFu)));
    }
    return true;
}

inline bool valid_decrypted_segment(std::wstring_view s) {
    if (s.empty() || s == L"." || s == L"..") return false;
    auto cps = wide_to_codepoints(s);
    if (!cps || cps->empty()) return false;
    for (uint32_t cp : *cps) {
        if (cp == L'/' || cp == L'\\' || cp < 0x20u || (cp >= 0x7Fu && cp <= 0x9Fu)) {
            return false;
        }
    }
    return true;
}

inline uint32_t rotl32(uint32_t v, int c) noexcept {
    return (v << c) | (v >> (32 - c));
}

inline void salsa20_8_core(uint32_t b[16]) noexcept {
    uint32_t x[16];
    std::memcpy(x, b, sizeof(x));
    for (int i = 0; i < 8; i += 2) {
        x[ 4] ^= rotl32(x[ 0] + x[12], 7);  x[ 8] ^= rotl32(x[ 4] + x[ 0], 9);
        x[12] ^= rotl32(x[ 8] + x[ 4], 13); x[ 0] ^= rotl32(x[12] + x[ 8], 18);
        x[ 9] ^= rotl32(x[ 5] + x[ 1], 7);  x[13] ^= rotl32(x[ 9] + x[ 5], 9);
        x[ 1] ^= rotl32(x[13] + x[ 9], 13); x[ 5] ^= rotl32(x[ 1] + x[13], 18);
        x[14] ^= rotl32(x[10] + x[ 6], 7);  x[ 2] ^= rotl32(x[14] + x[10], 9);
        x[ 6] ^= rotl32(x[ 2] + x[14], 13); x[10] ^= rotl32(x[ 6] + x[ 2], 18);
        x[ 3] ^= rotl32(x[15] + x[11], 7);  x[ 7] ^= rotl32(x[ 3] + x[15], 9);
        x[11] ^= rotl32(x[ 7] + x[ 3], 13); x[15] ^= rotl32(x[11] + x[ 7], 18);

        x[ 1] ^= rotl32(x[ 0] + x[ 3], 7);  x[ 2] ^= rotl32(x[ 1] + x[ 0], 9);
        x[ 3] ^= rotl32(x[ 2] + x[ 1], 13); x[ 0] ^= rotl32(x[ 3] + x[ 2], 18);
        x[ 6] ^= rotl32(x[ 5] + x[ 4], 7);  x[ 7] ^= rotl32(x[ 6] + x[ 5], 9);
        x[ 4] ^= rotl32(x[ 7] + x[ 6], 13); x[ 5] ^= rotl32(x[ 4] + x[ 7], 18);
        x[11] ^= rotl32(x[10] + x[ 9], 7);  x[ 8] ^= rotl32(x[11] + x[10], 9);
        x[ 9] ^= rotl32(x[ 8] + x[11], 13); x[10] ^= rotl32(x[ 9] + x[ 8], 18);
        x[12] ^= rotl32(x[15] + x[14], 7);  x[13] ^= rotl32(x[12] + x[15], 9);
        x[14] ^= rotl32(x[13] + x[12], 13); x[15] ^= rotl32(x[14] + x[13], 18);
    }
    for (int i = 0; i < 16; ++i) b[i] += x[i];
    SecureZeroMemory(x, sizeof(x));
}

inline void scrypt_block_mix_r8(uint32_t B[256], uint32_t Y[256]) noexcept {
    uint32_t X[16];
    std::memcpy(X, &B[15 * 16], 64);
    for (int i = 0; i < 16; ++i) {
        for (int w = 0; w < 16; ++w) X[w] ^= B[i * 16 + w];
        salsa20_8_core(X);
        int dest = (i % 2 == 0) ? (i / 2) : (8 + i / 2);
        std::memcpy(&Y[dest * 16], X, 64);
    }
    std::memcpy(B, Y, 256 * sizeof(uint32_t));
    SecureZeroMemory(X, sizeof(X));
}

inline bool scrypt_rclone_80(
    uint8_t const* pw, ULONG pwLen,
    uint8_t const* salt, ULONG saltLen,
    std::array<uint8_t, 80>& out80)
{
    BCRYPT_ALG_HANDLE hPrf = nullptr;
    if (BCryptOpenAlgorithmProvider(&hPrf, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG) < 0) {
        return false;
    }
    struct CloseAlg { BCRYPT_ALG_HANDLE h; ~CloseAlg() { if (h) BCryptCloseAlgorithmProvider(h, 0); } } closeAlg{hPrf};

    std::array<uint8_t, 1024> B{};
    if (BCryptDeriveKeyPBKDF2(hPrf, const_cast<PUCHAR>(pw), pwLen, const_cast<PUCHAR>(salt), saltLen, 1, B.data(), 1024, 0) < 0) {
        SecureZeroMemory(B.data(), B.size());
        return false;
    }

    constexpr size_t N = 16384;
    std::array<uint32_t, 256> X{};
    std::array<uint32_t, 256> Y{};
    for (size_t i = 0; i < 256; ++i) {
        X[i] = static_cast<uint32_t>(B[i * 4])
             | (static_cast<uint32_t>(B[i * 4 + 1]) << 8)
             | (static_cast<uint32_t>(B[i * 4 + 2]) << 16)
             | (static_cast<uint32_t>(B[i * 4 + 3]) << 24);
    }

    std::vector<uint32_t> V(N * 256);
    for (size_t i = 0; i < N; ++i) {
        std::memcpy(&V[i * 256], X.data(), 256 * sizeof(uint32_t));
        scrypt_block_mix_r8(X.data(), Y.data());
    }
    for (size_t i = 0; i < N; ++i) {
        size_t j = static_cast<size_t>(X[15 * 16] & (N - 1));
        uint32_t const* Vj = &V[j * 256];
        for (size_t w = 0; w < 256; ++w) X[w] ^= Vj[w];
        scrypt_block_mix_r8(X.data(), Y.data());
    }
    SecureZeroMemory(V.data(), V.size() * sizeof(uint32_t));

    for (size_t i = 0; i < 256; ++i) {
        B[i * 4]     = static_cast<uint8_t>(X[i] & 0xFFu);
        B[i * 4 + 1] = static_cast<uint8_t>((X[i] >> 8) & 0xFFu);
        B[i * 4 + 2] = static_cast<uint8_t>((X[i] >> 16) & 0xFFu);
        B[i * 4 + 3] = static_cast<uint8_t>((X[i] >> 24) & 0xFFu);
    }
    SecureZeroMemory(X.data(), sizeof(X));
    SecureZeroMemory(Y.data(), sizeof(Y));

    bool ok = BCryptDeriveKeyPBKDF2(
        hPrf, const_cast<PUCHAR>(pw), pwLen, B.data(), 1024, 1,
        out80.data(), static_cast<ULONG>(out80.size()), 0) >= 0;
    SecureZeroMemory(B.data(), B.size());
    return ok;
}

inline std::wstring encode_base32hex_lower(std::vector<uint8_t> const& src) {
    static constexpr wchar_t alphabet[] = L"0123456789abcdefghijklmnopqrstuv";
    if (src.empty()) return {};
    std::wstring out;
    out.reserve((src.size() * 8 + 4) / 5);
    uint32_t buffer = 0, bits = 0;
    for (uint8_t b : src) {
        buffer = (buffer << 8) | b;
        bits += 8;
        while (bits >= 5) {
            bits -= 5;
            out.push_back(alphabet[(buffer >> bits) & 0x1Fu]);
        }
    }
    if (bits > 0) {
        out.push_back(alphabet[(buffer << (5 - bits)) & 0x1Fu]);
    }
    return out;
}

inline std::optional<std::vector<uint8_t>> decode_base32hex_ci(std::wstring_view s) {
    if (s.empty() || s.back() == L'=') return std::nullopt;
    size_t rem = s.size() % 8;
    if (rem == 1 || rem == 3 || rem == 6) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(s.size() * 5 / 8);
    std::wstring lowered;
    lowered.reserve(s.size());
    uint32_t buffer = 0, bits = 0;
    for (wchar_t ch : s) {
        uint32_t val = 0;
        if (ch >= L'0' && ch <= L'9') {
            val = static_cast<uint32_t>(ch - L'0');
            lowered.push_back(ch);
        } else if (ch >= L'a' && ch <= L'v') {
            val = static_cast<uint32_t>(ch - L'a' + 10);
            lowered.push_back(ch);
        } else if (ch >= L'A' && ch <= L'V') {
            val = static_cast<uint32_t>(ch - L'A' + 10);
            lowered.push_back(static_cast<wchar_t>(ch - L'A' + L'a'));
        } else {
            return std::nullopt;
        }
        buffer = (buffer << 5) | val;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFFu));
        }
    }
    if (bits > 0 && (buffer & ((1u << bits) - 1u)) != 0) return std::nullopt;
    if (encode_base32hex_lower(out) != lowered) return std::nullopt;
    return out;
}

inline std::wstring encode_base64url_nopad(std::vector<uint8_t> const& src) {
    static constexpr wchar_t alphabet[] = L"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (src.empty()) return {};
    std::wstring out;
    out.reserve((src.size() * 4 + 2) / 3);
    size_t i = 0;
    while (i + 3 <= src.size()) {
        uint32_t n = (static_cast<uint32_t>(src[i]) << 16)
                   | (static_cast<uint32_t>(src[i + 1]) << 8)
                   | static_cast<uint32_t>(src[i + 2]);
        out.push_back(alphabet[(n >> 18) & 63u]);
        out.push_back(alphabet[(n >> 12) & 63u]);
        out.push_back(alphabet[(n >> 6) & 63u]);
        out.push_back(alphabet[n & 63u]);
        i += 3;
    }
    size_t rem = src.size() - i;
    if (rem == 1) {
        uint32_t n = static_cast<uint32_t>(src[i]);
        out.push_back(alphabet[(n >> 2) & 63u]);
        out.push_back(alphabet[(n << 4) & 63u]);
    } else if (rem == 2) {
        uint32_t n = (static_cast<uint32_t>(src[i]) << 8) | static_cast<uint32_t>(src[i + 1]);
        out.push_back(alphabet[(n >> 10) & 63u]);
        out.push_back(alphabet[(n >> 4) & 63u]);
        out.push_back(alphabet[(n << 2) & 63u]);
    }
    return out;
}

inline std::optional<std::vector<uint8_t>> decode_base64url_nopad(std::wstring_view s) {
    if (s.empty() || s.back() == L'=' || (s.size() % 4) == 1) return std::nullopt;
    std::vector<uint8_t> out;
    out.reserve(s.size() * 3 / 4);
    uint32_t buffer = 0, bits = 0;
    for (wchar_t ch : s) {
        uint32_t val = 0;
        if (ch >= L'A' && ch <= L'Z') val = static_cast<uint32_t>(ch - L'A');
        else if (ch >= L'a' && ch <= L'z') val = static_cast<uint32_t>(ch - L'a' + 26);
        else if (ch >= L'0' && ch <= L'9') val = static_cast<uint32_t>(ch - L'0' + 52);
        else if (ch == L'-') val = 62;
        else if (ch == L'_') val = 63;
        else return std::nullopt;
        buffer = (buffer << 6) | val;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFFu));
        }
    }
    if (bits > 0 && (buffer & ((1u << bits) - 1u)) != 0) return std::nullopt;
    if (encode_base64url_nopad(out) != s) return std::nullopt;
    return out;
}

inline std::wstring encode_base32768_safe(std::vector<uint8_t> const& src) {
    if (src.empty()) return {};
    std::wstring out;
    out.reserve((8 * src.size() + 14) / 15);
    uint8_t left = 0, leftn = 0;
    size_t pos = 0;
    while (pos < src.size()) {
        uint16_t chunk = static_cast<uint16_t>(left) << (15 - leftn);
        chunk |= static_cast<uint16_t>(src[pos]) << (7 - leftn);
        if (leftn < 7 && pos + 1 < src.size()) {
            chunk |= static_cast<uint16_t>(src[pos + 1]) >> (1 + leftn);
            left = src[pos + 1] & static_cast<uint8_t>((1u << (1 + leftn)) - 1u);
            ++leftn;
            pos += 2;
        } else {
            chunk |= static_cast<uint16_t>((1u << (7 - leftn)) - 1u);
            left = 0;
            leftn = 0;
            pos += 1;
        }
        uint16_t c15 = chunk & 0x7FFFu;
        uint16_t sym = safe_base32768_sorted[4 + (c15 >> 5)] | (c15 & 0x1Fu);
        out.push_back(static_cast<wchar_t>(sym));
    }
    if (leftn > 0) {
        left = static_cast<uint8_t>(left << (7 - leftn));
        left |= static_cast<uint8_t>((1u << (7 - leftn)) - 1u);
        uint16_t c7 = static_cast<uint16_t>(left & 0x7Fu);
        uint16_t sym = safe_base32768_sorted[c7 >> 5] | (c7 & 0x1Fu);
        out.push_back(static_cast<wchar_t>(sym));
    }
    return out;
}

inline std::optional<std::vector<uint8_t>> decode_base32768_safe(std::wstring_view s) {
    if (s.empty()) return std::nullopt;
    for (wchar_t ch : s) {
        if (ch == L'\r' || ch == L'\n') return std::nullopt;
    }
    static const std::array<uint16_t, 2048> decode_map = []() {
        std::array<uint16_t, 2048> m{};
        m.fill(0xFFFDu);
        for (size_t i = 0; i < 1024; ++i) {
            m[safe_base32768_sorted[4 + i] >> 5] = static_cast<uint16_t>(i << 5);
        }
        for (size_t i = 0; i < 4; ++i) {
            m[safe_base32768_sorted[i] >> 5] = static_cast<uint16_t>(i << 5);
        }
        return m;
    }();
    uint16_t const splitter = safe_base32768_sorted[4];

    std::vector<uint8_t> out;
    out.reserve(s.size() * 15 / 8 + 2);
    uint8_t left = 0, leftn = 0;
    for (size_t idx = 0; idx < s.size(); ++idx) {
        uint16_t unit = static_cast<uint16_t>(s[idx]);
        if (unit >= 0xD800u && unit <= 0xDFFFu) return std::nullopt;
        bool trailing = unit < splitter;
        uint16_t base = decode_map[unit >> 5];
        if (base == 0xFFFDu) return std::nullopt;
        uint16_t d = base | (unit & 0x1Fu);
        if (trailing) {
            if (idx + 1 != s.size()) return std::nullopt;
            if (leftn > 0) {
                out.push_back(static_cast<uint8_t>((left << (8 - leftn)) | (d >> (leftn - 1))));
            }
            break;
        }
        if (leftn > 0) {
            out.push_back(static_cast<uint8_t>((left << (8 - leftn)) | (d >> (7 + leftn))));
            out.push_back(static_cast<uint8_t>(d >> (leftn - 1)));
            left = static_cast<uint8_t>(d & ((1u << (leftn - 1)) - 1u));
            --leftn;
        } else {
            out.push_back(static_cast<uint8_t>(d >> 7));
            left = static_cast<uint8_t>(d & 0x7Fu);
            leftn = 7;
        }
    }
    if (encode_base32768_safe(out) != s) return std::nullopt;
    return out;
}

inline void mult_by_two(std::array<uint8_t, 16>& block) noexcept {
    uint8_t carry_last = block[15] >> 7;
    uint8_t prev_msb = 0;
    for (size_t j = 0; j < 16; ++j) {
        uint8_t msb = block[j] >> 7;
        block[j] = static_cast<uint8_t>((block[j] << 1) + prev_msb);
        prev_msb = msb;
    }
    if (carry_last != 0) block[0] ^= 0x87u;
}

inline void xor_block(std::array<uint8_t, 16>& dst, std::array<uint8_t, 16> const& src) noexcept {
    for (size_t i = 0; i < 16; ++i) dst[i] ^= src[i];
}

struct AesEcbHandle {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_KEY_HANDLE key = nullptr;
    std::vector<uint8_t> keyObj;
    ~AesEcbHandle() {
        if (key) BCryptDestroyKey(key);
        if (!keyObj.empty()) SecureZeroMemory(keyObj.data(), keyObj.size());
        if (alg) BCryptCloseAlgorithmProvider(alg, 0);
    }
    bool init(std::array<uint8_t, 32> const& rawKey) {
        if (BCryptOpenAlgorithmProvider(&alg, BCRYPT_AES_ALGORITHM, nullptr, 0) < 0) return false;
        if (BCryptSetProperty(
                alg, BCRYPT_CHAINING_MODE,
                reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                sizeof(BCRYPT_CHAIN_MODE_ECB), 0) < 0) return false;
        DWORD objLen = 0, got = 0;
        if (BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&objLen), sizeof(objLen), &got, 0) < 0 || !objLen) {
            return false;
        }
        keyObj.resize(objLen);
        return BCryptGenerateSymmetricKey(
            alg, &key, keyObj.data(), objLen,
            const_cast<PUCHAR>(rawKey.data()), static_cast<ULONG>(rawKey.size()), 0) >= 0;
    }
    bool transform_block(std::array<uint8_t, 16>& block, bool encrypt) const {
        ULONG outLen = 0;
        NTSTATUS st = encrypt
            ? BCryptEncrypt(key, block.data(), 16, nullptr, nullptr, 0, block.data(), 16, &outLen, 0)
            : BCryptDecrypt(key, block.data(), 16, nullptr, nullptr, 0, block.data(), 16, &outLen, 0);
        return st >= 0 && outLen == 16;
    }
};

inline std::optional<std::vector<uint8_t>> eme_transform(
    std::array<uint8_t, 32> const& nameKey,
    std::array<uint8_t, 16> const& tweak,
    std::vector<uint8_t> const& input,
    bool encrypt)
{
    constexpr size_t maxBlocks = 128;
    if (input.empty() || (input.size() % 16) != 0 || (input.size() / 16) > maxBlocks) {
        return std::nullopt;
    }
    AesEcbHandle aes;
    if (!aes.init(nameKey)) return std::nullopt;

    size_t const m = input.size() / 16;
    std::array<uint8_t, 16> li{};
    if (!aes.transform_block(li, true)) return std::nullopt;
    std::vector<std::array<uint8_t, 16>> l_table(m);
    for (size_t i = 0; i < m; ++i) {
        mult_by_two(li);
        l_table[i] = li;
    }

    std::vector<std::array<uint8_t, 16>> blocks(m);
    for (size_t j = 0; j < m; ++j) {
        std::memcpy(blocks[j].data(), &input[j * 16], 16);
        xor_block(blocks[j], l_table[j]);
        if (!aes.transform_block(blocks[j], encrypt)) return std::nullopt;
    }

    std::array<uint8_t, 16> mp = blocks[0];
    xor_block(mp, tweak);
    for (size_t j = 1; j < m; ++j) xor_block(mp, blocks[j]);

    std::array<uint8_t, 16> mc = mp;
    if (!aes.transform_block(mc, encrypt)) return std::nullopt;

    std::array<uint8_t, 16> m_mask = mp;
    xor_block(m_mask, mc);
    for (size_t j = 1; j < m; ++j) {
        mult_by_two(m_mask);
        xor_block(blocks[j], m_mask);
    }

    std::array<uint8_t, 16> ccc0 = mc;
    xor_block(ccc0, tweak);
    for (size_t j = 1; j < m; ++j) xor_block(ccc0, blocks[j]);
    blocks[0] = ccc0;

    std::vector<uint8_t> out(input.size());
    for (size_t j = 0; j < m; ++j) {
        if (!aes.transform_block(blocks[j], encrypt)) return std::nullopt;
        xor_block(blocks[j], l_table[j]);
        std::memcpy(&out[j * 16], blocks[j].data(), 16);
    }
    SecureZeroMemory(blocks.data(), blocks.size() * 16);
    SecureZeroMemory(l_table.data(), l_table.size() * 16);
    return out;
}

} // namespace detail

class NameCipher {
    std::array<uint8_t, 32> name_key_{};
    std::array<uint8_t, 16> name_tweak_{};
    Mode mode_ = Mode::Auto;

    uint32_t key_sum() const noexcept {
        uint32_t s = 0;
        for (uint8_t b : name_key_) s += b;
        return s;
    }

    std::optional<std::wstring> decrypt_standard_with(std::wstring_view seg, int encKind) const {
        std::optional<std::vector<uint8_t>> raw;
        if (encKind == 0) raw = detail::decode_base32hex_ci(seg);
        else if (encKind == 1) raw = detail::decode_base64url_nopad(seg);
        else raw = detail::decode_base32768_safe(seg);
        if (!raw || raw->empty() || (raw->size() % 16) != 0 || raw->size() > 2048) {
            return std::nullopt;
        }
        auto padded = detail::eme_transform(name_key_, name_tweak_, *raw, false);
        if (!padded || padded->empty() || (padded->size() % 16) != 0) return std::nullopt;
        uint8_t pad = padded->back();
        if (pad < 1 || pad > 16 || pad > padded->size()) {
            SecureZeroMemory(padded->data(), padded->size());
            return std::nullopt;
        }
        size_t plainLen = padded->size() - pad;
        for (size_t i = plainLen; i < padded->size(); ++i) {
            if ((*padded)[i] != pad) {
                SecureZeroMemory(padded->data(), padded->size());
                return std::nullopt;
            }
        }
        std::string_view utf8View(reinterpret_cast<char const*>(padded->data()), plainLen);
        auto wide = detail::utf8_to_wide(utf8View);
        SecureZeroMemory(padded->data(), padded->size());
        if (!wide || !detail::valid_decrypted_segment(*wide)) return std::nullopt;
        return wide;
    }

    std::optional<std::wstring> obfuscate_segment(std::wstring_view plain) const {
        if (!detail::valid_decrypted_segment(plain)) return std::nullopt;
        auto cps = detail::wide_to_codepoints(plain);
        if (!cps) return std::nullopt;
        uint32_t dir = 0;
        for (uint32_t cp : *cps) dir += cp;
        dir %= 256u;
        std::wstring out = std::to_wstring(dir) + L".";
        dir += key_sum();
        for (uint32_t cp : *cps) {
            if (cp == L'!') {
                out += L"!!";
            } else if (cp >= L'0' && cp <= L'9') {
                uint32_t thisdir = (dir % 9u) + 1u;
                detail::append_codepoint_wide(out, L'0' + ((cp - L'0' + thisdir) % 10u));
            } else if ((cp >= L'A' && cp <= L'Z') || (cp >= L'a' && cp <= L'z')) {
                uint32_t thisdir = (dir % 25u) + 1u;
                uint32_t pos = cp - L'A';
                if (pos >= 26u) pos -= 6u;
                pos = (pos + thisdir) % 52u;
                if (pos >= 26u) pos += 6u;
                detail::append_codepoint_wide(out, L'A' + pos);
            } else if (cp >= 0xA0u && cp <= 0xFFu) {
                uint32_t thisdir = (dir % 95u) + 1u;
                detail::append_codepoint_wide(out, 0xA0u + ((cp - 0xA0u + thisdir) % 96u));
            } else if (cp >= 0x100u) {
                uint32_t thisdir = (dir % 127u) + 1u;
                uint32_t base = cp - (cp % 256u);
                uint32_t next = base + ((cp - base + thisdir) % 256u);
                if (next > 0x10FFFFu || (next >= 0xD800u && next <= 0xDFFFu)) {
                    out.push_back(L'!');
                    detail::append_codepoint_wide(out, cp);
                } else {
                    detail::append_codepoint_wide(out, next);
                }
            } else {
                detail::append_codepoint_wide(out, cp);
            }
        }
        return out;
    }

    std::optional<std::wstring> deobfuscate_segment(std::wstring_view ct, bool allowBang) const {
        auto dot = ct.find(L'.');
        if (dot == std::wstring_view::npos || dot + 1 >= ct.size()) return std::nullopt;
        auto before = ct.substr(0, dot);
        auto after = ct.substr(dot + 1);
        if (before == L"!") {
            if (!allowBang || !detail::valid_decrypted_segment(after)) return std::nullopt;
            return std::wstring(after);
        }
        if (before.empty() || before.size() > 3) return std::nullopt;
        if (before.size() > 1 && before.front() == L'0') return std::nullopt;
        uint32_t num = 0;
        for (wchar_t ch : before) {
            if (ch < L'0' || ch > L'9') return std::nullopt;
            num = num * 10u + static_cast<uint32_t>(ch - L'0');
        }
        if (num > 255u) return std::nullopt;
        auto cps = detail::wide_to_codepoints(after);
        if (!cps || cps->empty()) return std::nullopt;

        uint32_t dir = num + key_sum();
        std::wstring out;
        out.reserve(after.size());
        bool inQuote = false;
        for (uint32_t cp : *cps) {
            if (inQuote) {
                if (!detail::append_codepoint_wide(out, cp)) return std::nullopt;
                inQuote = false;
            } else if (cp == L'!') {
                inQuote = true;
            } else if (cp >= L'0' && cp <= L'9') {
                uint32_t thisdir = (dir % 9u) + 1u;
                uint32_t off = (cp + 10u - L'0' - thisdir) % 10u;
                detail::append_codepoint_wide(out, L'0' + off);
            } else if ((cp >= L'A' && cp <= L'Z') || (cp >= L'a' && cp <= L'z')) {
                uint32_t thisdir = (dir % 25u) + 1u;
                uint32_t pos = cp - L'A';
                if (pos >= 26u) pos -= 6u;
                pos = (pos + 52u - thisdir) % 52u;
                if (pos >= 26u) pos += 6u;
                detail::append_codepoint_wide(out, L'A' + pos);
            } else if (cp >= 0xA0u && cp <= 0xFFu) {
                uint32_t thisdir = (dir % 95u) + 1u;
                uint32_t off = (cp + 96u - 0xA0u - thisdir) % 96u;
                detail::append_codepoint_wide(out, 0xA0u + off);
            } else if (cp >= 0x100u) {
                uint32_t thisdir = (dir % 127u) + 1u;
                uint32_t base = cp - (cp % 256u);
                uint32_t off = (cp + 256u - base - thisdir) % 256u;
                if (!detail::append_codepoint_wide(out, base + off)) return std::nullopt;
            } else {
                if (!detail::append_codepoint_wide(out, cp)) return std::nullopt;
            }
        }
        if (inQuote || !detail::valid_decrypted_segment(out)) return std::nullopt;
        auto reenc = obfuscate_segment(out);
        if (!reenc || *reenc != ct) return std::nullopt;
        return out;
    }

public:
    NameCipher() = default;
    NameCipher(std::array<uint8_t, 32> key, std::array<uint8_t, 16> tweak, Mode mode) noexcept
        : name_key_(key), name_tweak_(tweak), mode_(mode) {}
    NameCipher(NameCipher const&) = default;
    NameCipher& operator=(NameCipher const&) = default;
    NameCipher(NameCipher&& other) noexcept
        : name_key_(other.name_key_), name_tweak_(other.name_tweak_), mode_(other.mode_) {
        other.clear();
    }
    NameCipher& operator=(NameCipher&& other) noexcept {
        if (this != &other) {
            clear();
            name_key_ = other.name_key_;
            name_tweak_ = other.name_tweak_;
            mode_ = other.mode_;
            other.clear();
        }
        return *this;
    }
    ~NameCipher() { clear(); }

    void clear() noexcept {
        SecureZeroMemory(name_key_.data(), name_key_.size());
        SecureZeroMemory(name_tweak_.data(), name_tweak_.size());
    }

    Mode mode() const noexcept { return mode_; }
    void set_mode(Mode m) noexcept { mode_ = m; }

    // Returns std::nullopt when `password` is empty (preserving raw folder names verbatim).
    // Throws std::runtime_error only if `password` is non-empty and CNG key derivation fails.
    static std::optional<NameCipher> derive(
        std::wstring_view password,
        std::wstring_view salt = {},
        Mode mode = Mode::Auto)
    {
        if (password.empty()) return std::nullopt;
        auto pwUtf8 = detail::wide_to_utf8(password);
        auto saltUtf8 = detail::wide_to_utf8(salt);
        if (!pwUtf8 || pwUtf8->empty() || !saltUtf8) {
            if (pwUtf8) wipe_string(*pwUtf8);
            if (saltUtf8) wipe_string(*saltUtf8);
            throw std::runtime_error("Invalid decryption key characters");
        }
        uint8_t const* saltPtr = saltUtf8->empty()
            ? rclone_default_salt.data()
            : reinterpret_cast<uint8_t const*>(saltUtf8->data());
        ULONG saltLen = saltUtf8->empty()
            ? static_cast<ULONG>(rclone_default_salt.size())
            : static_cast<ULONG>(saltUtf8->size());

        std::array<uint8_t, 80> derived{};
        bool ok = detail::scrypt_rclone_80(
            reinterpret_cast<uint8_t const*>(pwUtf8->data()),
            static_cast<ULONG>(pwUtf8->size()),
            saltPtr, saltLen, derived);
        wipe_string(*pwUtf8);
        wipe_string(*saltUtf8);
        if (!ok) {
            SecureZeroMemory(derived.data(), derived.size());
            throw std::runtime_error("Unable to derive transparent name decryption key");
        }
        std::array<uint8_t, 32> nk{};
        std::array<uint8_t, 16> nt{};
        std::memcpy(nk.data(), &derived[32], 32);
        std::memcpy(nt.data(), &derived[64], 16);
        SecureZeroMemory(derived.data(), derived.size());
        return NameCipher(nk, nt, mode);
    }

    std::optional<std::wstring> try_decrypt_segment(std::wstring_view segment) const {
        if (segment.empty()) return std::nullopt;
        switch (mode_) {
            case Mode::StandardBase32: return decrypt_standard_with(segment, 0);
            case Mode::StandardBase64: return decrypt_standard_with(segment, 1);
            case Mode::StandardBase32768: return decrypt_standard_with(segment, 2);
            case Mode::Obfuscate: return deobfuscate_segment(segment, true);
            case Mode::Auto:
            default: {
                for (int enc : {0, 1, 2}) {
                    if (auto dec = decrypt_standard_with(segment, enc)) return dec;
                }
                return deobfuscate_segment(segment, false);
            }
        }
    }

    std::wstring decrypt_segment_lossy(std::wstring_view segment) const {
        if (auto dec = try_decrypt_segment(segment)) return std::move(*dec);
        return std::wstring(segment);
    }

    std::wstring decrypt_path_lossy(std::wstring_view slashPath) const {
        if (slashPath.empty()) return {};
        std::wstring out;
        out.reserve(slashPath.size());
        size_t i = 0;
        while (i <= slashPath.size()) {
            size_t j = slashPath.find(L'/', i);
            if (j == std::wstring_view::npos) j = slashPath.size();
            auto part = slashPath.substr(i, j - i);
            if (i > 0) out.push_back(L'/');
            if (!part.empty()) out += decrypt_segment_lossy(part);
            if (j == slashPath.size()) break;
            i = j + 1;
        }
        return out;
    }
};

} // namespace transparent_name_crypt