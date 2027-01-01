#pragma once
// Compile-time sorted blacklist of already-compressed / high-entropy extensions
// skipped by CloudSync transparent compression.
// MUST remain 100% identical to `sdk/rust/src/transform_entropy.rs::HIGH_ENTROPY_EXTENSIONS`
// (verified by automated parity unit test).
//
// Performance contract: zero heap allocation, zero filesystem I/O, zero locks,
// zero IPC (~15-50 ns per Explorer right-click query).

#include <algorithm>
#include <array>
#include <string_view>

namespace cloudsync {

inline constexpr std::array<std::string_view, 253> kHighEntropyExtensions = {{
    "3ds", "3g2", "3gp", "3mf", "7z", "aab", "aac", "ac3", "ace", "aes", "age", "alac", "amr",
    "ape", "apk", "apng", "appimage", "appx", "appxbundle", "arj", "arw", "asar", "asc", "asf",
    "astc", "av1", "avi", "avif", "avro", "awb", "azw3", "ba2", "bik", "bitlocker", "bk2", "blend",
    "bpg", "br", "brotli", "bsa", "bundle", "bz2", "cab", "cb7", "cbr", "cbz", "chd", "chm",
    "cia", "ckpt", "cr2", "cr3", "crx", "cso", "cur", "dds", "deb", "dff", "divx", "djv", "djvu",
    "dmg", "dng", "docm", "docx", "dotx", "dsf", "dts", "dtshd", "eac3", "ear", "egg", "enc",
    "eot", "epub", "esd", "exr", "f4v", "fbx", "flac", "flatpak", "flif", "flv", "gcz", "gguf",
    "gif", "glb", "gpg", "gz", "gzip", "h264", "h265", "h5", "hc", "hdf5", "heic", "heif", "hevc",
    "hif", "icns", "ico", "ipa", "ivf", "j2k", "jar", "jfif", "jks", "jp2", "jpe", "jpeg", "jpf",
    "jpg", "jpx", "jxl", "kdb", "kdbx", "key", "keystore", "ktx", "ktx2", "lha", "luks", "lz",
    "lz4", "lzh", "lzma", "lzo", "m2ts", "m2v", "m4a", "m4b", "m4p", "m4v", "mka", "mkv", "mobi",
    "mov", "mp3", "mp4", "mpc", "mpeg", "mpg", "mpq", "msix", "msixbundle", "mts", "mxf", "nds",
    "nef", "npz", "nso", "nsp", "numbers", "nupkg", "odf", "odg", "odp", "ods", "odt", "ofr",
    "oga", "ogg", "ogm", "ogv", "onepkg", "onnx", "opus", "orc", "orf", "oxps", "p12", "pages",
    "pak", "par2", "parquet", "pbo", "pbp", "pck", "pef", "pfx", "pgp", "pkg", "png", "potx",
    "ppsx", "pptm", "pptx", "pt", "pth", "pub", "pvr", "qoi", "ra", "raf", "rar", "rclone", "rm",
    "rmvb", "rpm", "rvz", "rw2", "safetensors", "skp", "snap", "snappy", "spx", "squashfs", "srw",
    "swm", "sz", "tak", "tbz2", "tc", "tgz", "ts", "tta", "txz", "tzst", "uasset", "unity3d",
    "upk", "usdz", "veracrypt", "vob", "vp8", "vp9", "vpk", "vsdx", "vsix", "war", "wbfs", "webm",
    "webp", "whl", "wim", "wma", "wmv", "woff", "woff2", "wv", "xci", "xlsm", "xlsx", "xltx",
    "xpi", "xps", "xvid", "xz", "z", "zip", "zst", "zstd", "zz",
}};

constexpr bool high_entropy_extensions_strictly_sorted() noexcept {
    for (size_t i = 1; i < kHighEntropyExtensions.size(); ++i) {
        if (!(kHighEntropyExtensions[i - 1] < kHighEntropyExtensions[i])) return false;
    }
    return true;
}
static_assert(high_entropy_extensions_strictly_sorted(),
              "kHighEntropyExtensions must be strictly sorted and unique");

inline bool ends_with_clsy_ci(std::wstring_view leaf) noexcept {
    if (leaf.size() <= 5) return false;
    auto tail = leaf.substr(leaf.size() - 5);
    auto lower = [](wchar_t c) noexcept -> wchar_t {
        return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + 32) : c;
    };
    return tail[0] == L'.' && lower(tail[1]) == L'c' && lower(tail[2]) == L'l' &&
           lower(tail[3]) == L's' && lower(tail[4]) == L'y';
}

inline bool is_high_entropy_file_path(std::wstring_view path) noexcept {
    const auto sep = path.find_last_of(L"\\/");
    std::wstring_view leaf = (sep == std::wstring_view::npos) ? path : path.substr(sep + 1);
    if (leaf.empty()) return false;
    if (ends_with_clsy_ci(leaf)) {
        const auto stem = leaf.substr(0, leaf.size() - 5);
        if (stem.find(L'.') != std::wstring_view::npos) leaf = stem;
    }
    const auto dot = leaf.find_last_of(L'.');
    if (dot == std::wstring_view::npos) return false;
    const auto extW = leaf.substr(dot + 1);
    if (extW.empty() || extW.size() > 16) return false;
    char ext[16]{};
    for (size_t i = 0; i < extW.size(); ++i) {
        const wchar_t c = extW[i];
        if (c > 0x7F) return false;
        ext[i] = (c >= L'A' && c <= L'Z') ? static_cast<char>(c + 32) : static_cast<char>(c);
    }
    return std::binary_search(kHighEntropyExtensions.begin(), kHighEntropyExtensions.end(),
                              std::string_view(ext, extW.size()));
}

} // namespace cloudsync
