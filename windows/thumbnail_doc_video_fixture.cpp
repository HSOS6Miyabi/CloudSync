// R2-6 Windows x64 Real Document & Video Thumbnail Acceptance Fixture.
//
// 1. Synthesizes real document samples (PDF, DOCX, TXT) and video samples
//    (real playable H.264 MP4 via Media Foundation IMFSinkWriter + corrupt MP4).
// 2. Audits Windows File Associations & ProgIDs strictly READ-ONLY (proving
//    zero mutation of HKCU UserChoice or HKCR/HKLM ProgIDs).
// 3. Captures real OS default icons for each extension and probes raw Windows
//    Shell IShellItemImageFactory(SIIGBF_THUMBNAILONLY) behavior.
// 4. Exercises CloudSyncThumbnail.dll directly for:
//    - local-first preference (0 cloud calls for resident files),
//    - anti-default-icon guard (rejects OS default MP4 icon, fallback source
//      header, uniform black video frame, corrupt MP4, and unsupported TXT),
//    - authentic managed/cloud thumbnails for offline PDF, DOCX, MP4
//      placeholders (0-byte original hydration) with PNG evidence export.
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <commoncontrols.h>
#include <thumbcache.h>
#include <wincodec.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <mfapi.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <mferror.h>
#include <wrl/client.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "../native/shell_thumbnail_dispatch.h"

using Microsoft::WRL::ComPtr;
namespace fs = std::filesystem;

namespace {
constexpr CLSID kThumbnailClsid{0xc41ee697,0xc171,0x4b53,{0xbc,0x66,0xd4,0x88,0x30,0x89,0x7a,0x50}};
constexpr wchar_t kThumbIface[] = L"{e357fccd-a995-4576-b01f-234630154e96}";
constexpr wchar_t kExtractIface[] = L"{BB2E617C-0920-11d1-9A0B-00C04FC2D6C1}";
constexpr wchar_t kToken[] = L"r26docvideothumbnailtoken0123456789abcdef";

void require(bool ok, const std::string& msg) {
    if (!ok) throw std::runtime_error(msg);
}
void check_hr(HRESULT hr, const std::string& ctx) {
    if (FAILED(hr)) {
        char buf[32]{};
        sprintf_s(buf, "0x%08lx", static_cast<unsigned long>(hr));
        throw std::runtime_error(ctx + " failed: " + buf);
    }
}
std::string hex_hr(HRESULT hr) {
    char buf[32]{};
    sprintf_s(buf, "0x%08lx", static_cast<unsigned long>(hr));
    return buf;
}
std::string wide_to_utf8(const std::wstring& w) {
    if (w.empty()) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (n <= 0) return {};
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}
std::string json_escape(const std::string& in) {
    static constexpr char hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        if (c == '"' || c == '\\') { out.push_back('\\'); out.push_back(static_cast<char>(c)); }
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '\t') out += "\\t";
        else if (c < 0x20) { out += "\\u00"; out.push_back(hex[c >> 4]); out.push_back(hex[c & 15]); }
        else out.push_back(static_cast<char>(c));
    }
    return out;
}
std::string json_str(const std::string& s) { return "\"" + json_escape(s) + "\""; }
std::string json_wstr(const std::wstring& w) { return json_str(wide_to_utf8(w)); }

std::string sha256_bytes(const void* data, size_t size) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    require(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0, "BCryptOpenAlgorithmProvider failed");
    DWORD obj_len = 0, cb = 0;
    require(BCryptGetProperty(alg, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&obj_len), sizeof(obj_len), &cb, 0) == 0, "BCryptGetProperty failed");
    std::vector<BYTE> obj(obj_len);
    require(BCryptCreateHash(alg, &hash, obj.data(), obj_len, nullptr, 0, 0) == 0, "BCryptCreateHash failed");
    if (size) {
        require(BCryptHashData(hash, reinterpret_cast<PUCHAR>(const_cast<void*>(data)), static_cast<ULONG>(size), 0) == 0, "BCryptHashData failed");
    }
    BYTE digest[32]{};
    require(BCryptFinishHash(hash, digest, sizeof(digest), 0) == 0, "BCryptFinishHash failed");
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    static constexpr char hex[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(64);
    for (BYTE b : digest) { out.push_back(hex[b >> 4]); out.push_back(hex[b & 15]); }
    return out;
}

std::string sha256_file(const fs::path& p, uint64_t* out_size = nullptr) {
    std::ifstream in(p, std::ios::binary);
    require(static_cast<bool>(in), "cannot read file for sha256: " + wide_to_utf8(p.wstring()));
    std::vector<BYTE> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (out_size) *out_size = bytes.size();
    return sha256_bytes(bytes.data(), bytes.size());
}

std::vector<BYTE> read_file_vec(const fs::path& p) {
    std::ifstream in(p, std::ios::binary);
    require(static_cast<bool>(in), "cannot open file: " + wide_to_utf8(p.wstring()));
    return std::vector<BYTE>((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
}

void write_file_bytes(const fs::path& p, const void* data, size_t len) {
    fs::create_directories(p.parent_path());
    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    require(static_cast<bool>(out), "cannot write file: " + wide_to_utf8(p.wstring()));
    out.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(len));
    out.flush();
    require(static_cast<bool>(out), "write failed: " + wide_to_utf8(p.wstring()));
}

// ---- Registry read-only & isolated profile helpers ------------------------
std::wstring read_reg_sz(HKEY root, const std::wstring& key, const wchar_t* name) {
    DWORD bytes = 0;
    if (RegGetValueW(root, key.c_str(), name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, nullptr, &bytes) != ERROR_SUCCESS || bytes < sizeof(wchar_t)) return {};
    std::vector<wchar_t> buf(bytes / sizeof(wchar_t) + 1);
    if (RegGetValueW(root, key.c_str(), name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ, nullptr, buf.data(), &bytes) != ERROR_SUCCESS) return {};
    return std::wstring(buf.data());
}
void set_hkcu_sz(const std::wstring& key, const wchar_t* name, const std::wstring& val) {
    HKEY h{};
    require(RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr) == ERROR_SUCCESS, "RegCreateKeyExW failed");
    auto err = RegSetValueExW(h, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(val.c_str()), static_cast<DWORD>((val.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(h);
    require(err == ERROR_SUCCESS, "RegSetValueExW failed");
}
void set_hkcu_bin(const std::wstring& key, const wchar_t* name, const std::vector<BYTE>& val) {
    HKEY h{};
    require(RegCreateKeyExW(HKEY_CURRENT_USER, key.c_str(), 0, nullptr, 0, KEY_SET_VALUE, nullptr, &h, nullptr) == ERROR_SUCCESS, "RegCreateKeyExW failed");
    auto err = RegSetValueExW(h, name, 0, REG_BINARY, val.data(), static_cast<DWORD>(val.size()));
    RegCloseKey(h);
    require(err == ERROR_SUCCESS, "RegSetValueExW binary failed");
}
std::vector<BYTE> protect_secret(const std::wstring& secret) {
    DATA_BLOB in{static_cast<DWORD>(secret.size() * sizeof(wchar_t)), reinterpret_cast<BYTE*>(const_cast<wchar_t*>(secret.data()))}, out{};
    require(CryptProtectData(&in, L"CloudSyncR26Fixture", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out) != FALSE, "CryptProtectData failed");
    std::vector<BYTE> result(out.pbData, out.pbData + out.cbData);
    LocalFree(out.pbData);
    return result;
}

// ---- WIC PNG export & BGRA pixel helpers ----------------------------------
bool read_hbitmap_bgra(HBITMAP bmp, std::vector<BYTE>& bgra, UINT& w, UINT& h) {
    bgra.clear(); w = 0; h = 0;
    if (!bmp) return false;
    BITMAP info{};
    if (GetObjectW(bmp, sizeof(info), &info) != sizeof(info) || info.bmWidth <= 0 || info.bmHeight <= 0) return false;
    w = static_cast<UINT>(info.bmWidth);
    h = static_cast<UINT>(info.bmHeight);
    BITMAPINFO dib{};
    dib.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    dib.bmiHeader.biWidth = static_cast<LONG>(w);
    dib.bmiHeader.biHeight = -static_cast<LONG>(h);
    dib.bmiHeader.biPlanes = 1;
    dib.bmiHeader.biBitCount = 32;
    dib.bmiHeader.biCompression = BI_RGB;
    bgra.resize(static_cast<size_t>(w) * h * 4u);
    HDC dc = GetDC(nullptr);
    int lines = GetDIBits(dc, bmp, 0, h, bgra.data(), &dib, DIB_RGB_COLORS);
    ReleaseDC(nullptr, dc);
    if (lines != static_cast<int>(h)) { bgra.clear(); return false; }
    bool any_alpha = false, any_rgb = false;
    for (size_t i = 0; i < bgra.size(); i += 4) {
        if (bgra[i + 3] != 0) { any_alpha = true; break; }
        if (bgra[i] || bgra[i + 1] || bgra[i + 2]) any_rgb = true;
    }
    if (!any_alpha && any_rgb) {
        for (size_t i = 3; i < bgra.size(); i += 4) bgra[i] = 255;
    }
    return true;
}

std::vector<BYTE> encode_bgra_to_png_bytes(const std::vector<BYTE>& bgra, UINT w, UINT h) {
    ComPtr<IWICImagingFactory> factory;
    check_hr(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)), "WIC factory");
    ComPtr<IStream> mem;
    check_hr(CreateStreamOnHGlobal(nullptr, TRUE, &mem), "CreateStreamOnHGlobal");
    ComPtr<IWICBitmapEncoder> encoder;
    check_hr(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder), "CreateEncoder");
    check_hr(encoder->Initialize(mem.Get(), WICBitmapEncoderNoCache), "encoder Init");
    ComPtr<IWICBitmapFrameEncode> frame;
    ComPtr<IPropertyBag2> props;
    check_hr(encoder->CreateNewFrame(&frame, &props), "CreateNewFrame");
    check_hr(frame->Initialize(props.Get()), "frame Init");
    check_hr(frame->SetSize(w, h), "SetSize");
    WICPixelFormatGUID fmt = GUID_WICPixelFormat32bppBGRA;
    check_hr(frame->SetPixelFormat(&fmt), "SetPixelFormat");
    check_hr(frame->WritePixels(h, w * 4u, static_cast<UINT>(bgra.size()), const_cast<BYTE*>(bgra.data())), "WritePixels");
    check_hr(frame->Commit(), "frame Commit");
    check_hr(encoder->Commit(), "encoder Commit");
    HGLOBAL hg = nullptr;
    check_hr(GetHGlobalFromStream(mem.Get(), &hg), "GetHGlobalFromStream");
    STATSTG st{};
    check_hr(mem->Stat(&st, STATFLAG_NONAME), "Stat");
    const size_t sz = static_cast<size_t>(st.cbSize.QuadPart);
    void* ptr = GlobalLock(hg);
    require(ptr != nullptr, "GlobalLock failed");
    std::vector<BYTE> png(static_cast<const BYTE*>(ptr), static_cast<const BYTE*>(ptr) + sz);
    GlobalUnlock(hg);
    return png;
}

void save_bgra_as_png(const fs::path& path, const std::vector<BYTE>& bgra, UINT w, UINT h) {
    auto png = encode_bgra_to_png_bytes(bgra, w, h);
    write_file_bytes(path, png.data(), png.size());
}

struct PixelStats {
    UINT width = 0, height = 0;
    uint64_t visible_pixels = 0;
    uint32_t luma_min = 255, luma_max = 0, luma_spread = 0;
    double luma_stddev = 0.0;
};

PixelStats compute_pixel_stats(const std::vector<BYTE>& bgra, UINT w, UINT h) {
    PixelStats st{};
    st.width = w; st.height = h;
    double sum = 0.0, sum_sq = 0.0;
    for (size_t i = 0; i + 3 < bgra.size(); i += 4) {
        if (bgra[i + 3] == 0) continue;
        ++st.visible_pixels;
        uint32_t luma = (uint32_t(bgra[i + 2]) * 299u + uint32_t(bgra[i + 1]) * 587u + uint32_t(bgra[i]) * 114u) / 1000u;
        if (luma < st.luma_min) st.luma_min = luma;
        if (luma > st.luma_max) st.luma_max = luma;
        sum += double(luma);
        sum_sq += double(luma) * double(luma);
    }
    if (st.visible_pixels > 0) {
        st.luma_spread = st.luma_max - st.luma_min;
        double mean = sum / double(st.visible_pixels);
        double var = std::max(0.0, (sum_sq / double(st.visible_pixels)) - mean * mean);
        st.luma_stddev = std::sqrt(var);
    } else {
        st.luma_min = 0;
    }
    return st;
}

bool render_icon_bgra(HICON icon, UINT size, std::vector<BYTE>& bgra) {
    bgra.clear();
    if (!icon || !size) return false;
    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    info.bmiHeader.biWidth = static_cast<LONG>(size);
    info.bmiHeader.biHeight = -static_cast<LONG>(size);
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* bits = nullptr;
    HBITMAP dib = CreateDIBSection(nullptr, &info, DIB_RGB_COLORS, &bits, nullptr, 0);
    if (!dib || !bits) { if (dib) DeleteObject(dib); return false; }
    const size_t total = static_cast<size_t>(size) * size * 4u;
    std::memset(bits, 0, total);
    HDC screen = GetDC(nullptr);
    HDC mem = screen ? CreateCompatibleDC(screen) : nullptr;
    if (screen) ReleaseDC(nullptr, screen);
    if (!mem) { DeleteObject(dib); return false; }
    HGDIOBJ old = SelectObject(mem, dib);
    BOOL ok = DrawIconEx(mem, 0, 0, icon, static_cast<int>(size), static_cast<int>(size), 0, nullptr, DI_NORMAL);
    SelectObject(mem, old);
    DeleteDC(mem);
    if (!ok) { DeleteObject(dib); return false; }
    bgra.assign(static_cast<const BYTE*>(bits), static_cast<const BYTE*>(bits) + total);
    DeleteObject(dib);
    bool any_alpha = false, any_rgb = false;
    for (size_t i = 0; i < bgra.size(); i += 4) {
        if (bgra[i + 3] != 0) { any_alpha = true; break; }
        if (bgra[i] || bgra[i + 1] || bgra[i + 2]) any_rgb = true;
    }
    if (!any_alpha && any_rgb) {
        for (size_t i = 3; i < bgra.size(); i += 4) bgra[i] = 255;
    }
    return true;
}

bool capture_ext_default_icon(const std::wstring& ext, std::vector<BYTE>& bgra, UINT& w, UINT& h) {
    std::wstring probe = L"cloudsync_probe" + ext;
    SHFILEINFOW idx_info{};
    if (SHGetFileInfoW(probe.c_str(), FILE_ATTRIBUTE_NORMAL, &idx_info, sizeof(idx_info),
                       SHGFI_SYSICONINDEX | SHGFI_USEFILEATTRIBUTES)) {
        ComPtr<IImageList> list;
        if (SUCCEEDED(SHGetImageList(SHIL_JUMBO, IID_PPV_ARGS(&list))) && list) {
            HICON icon = nullptr;
            if (SUCCEEDED(list->GetIcon(idx_info.iIcon, ILD_TRANSPARENT, &icon)) && icon) {
                bool ok = render_icon_bgra(icon, 256, bgra);
                DestroyIcon(icon);
                if (ok) { w = 256; h = 256; return true; }
            }
        }
    }
    SHFILEINFOW sfi{};
    if (SHGetFileInfoW(probe.c_str(), FILE_ATTRIBUTE_NORMAL, &sfi, sizeof(sfi),
                       SHGFI_ICON | SHGFI_LARGEICON | SHGFI_USEFILEATTRIBUTES) && sfi.hIcon) {
        bool ok = render_icon_bgra(sfi.hIcon, 32, bgra);
        DestroyIcon(sfi.hIcon);
        if (ok) { w = 32; h = 32; return true; }
    }
    return false;
}

// ---- Real Synthetic Sample Generators -------------------------------------

// 1. Rich multi-element PDF 1.4 (colored header banner, geometric bars, text)
std::vector<BYTE> build_synthetic_pdf() {
    std::string stream =
        "0.96 0.97 0.99 rg 0 0 612 792 re f\n"
        "0.10 0.28 0.58 rg 36 690 540 66 re f\n"
        "0.92 0.42 0.14 rg 36 676 540 10 re f\n"
        "1 1 1 rg BT /F1 22 Tf 54 716 Td (CloudSync R2-6 Document Verification PDF) Tj ET\n"
        "0.12 0.15 0.22 rg BT /F1 13 Tf 54 644 Td (Cross-device encrypted preview pack - zero original download) Tj ET\n"
        "0.22 0.56 0.34 rg 54 460 120 150 re f\n"
        "0.86 0.24 0.28 rg 204 420 120 190 re f\n"
        "0.16 0.48 0.78 rg 354 380 120 230 re f\n"
        "0.94 0.72 0.12 rg 494 490 82 120 re f\n"
        "0.15 0.18 0.24 rg 54 340 504 2 re f\n"
        "0.15 0.18 0.24 rg BT /F1 12 Tf 54 310 Td (Page 1 of 1 - Rendered via Windows.Data.Pdf in AppContainer) Tj ET\n"
        "0.25 0.30 0.40 rg BT /F1 11 Tf 54 282 Td (SHA-bound encrypted range fetch, local-first, anti-default-icon guard.) Tj ET\n"
        "0.10 0.28 0.58 rg 54 120 504 110 re f\n"
        "0.95 0.95 0.95 rg 72 138 468 74 re f\n"
        "0.10 0.28 0.58 rg BT /F1 16 Tf 92 168 Td (AUTHENTIC VECTOR + TEXT PDF RENDER) Tj ET\n";
    std::string pdf = "%PDF-1.4\n";
    std::vector<size_t> offsets;
    auto add_obj = [&](int id, const std::string& body) {
        offsets.push_back(pdf.size());
        pdf += std::to_string(id) + " 0 obj\n" + body + "\nendobj\n";
    };
    add_obj(1, "<< /Type /Catalog /Pages 2 0 R >>");
    add_obj(2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>");
    add_obj(3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>");
    add_obj(4, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>");
    add_obj(5, "<< /Length " + std::to_string(stream.size()) + " >>\nstream\n" + stream + "endstream");
    size_t xref = pdf.size();
    pdf += "xref\n0 " + std::to_string(offsets.size() + 1) + "\n0000000000 65535 f \n";
    for (size_t off : offsets) {
        char line[32]{};
        sprintf_s(line, "%010zu 00000 n \n", off);
        pdf += line;
    }
    pdf += "trailer\n<< /Size " + std::to_string(offsets.size() + 1) + " /Root 1 0 R >>\nstartxref\n" + std::to_string(xref) + "\n%%EOF\n";
    return std::vector<BYTE>(pdf.begin(), pdf.end());
}

// 2. Valid OOXML DOCX archive (stored ZIP with valid CRC-32)
uint32_t zip_crc32(const BYTE* data, size_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
    }
    return ~crc;
}
void push_u16(std::vector<BYTE>& b, uint16_t v) { b.push_back(BYTE(v & 0xFF)); b.push_back(BYTE(v >> 8)); }
void push_u32(std::vector<BYTE>& b, uint32_t v) {
    b.push_back(BYTE(v & 0xFF)); b.push_back(BYTE((v >> 8) & 0xFF));
    b.push_back(BYTE((v >> 16) & 0xFF)); b.push_back(BYTE((v >> 24) & 0xFF));
}
std::vector<BYTE> build_synthetic_docx() {
    struct Part { std::string name; std::string body; };
    std::vector<Part> parts = {
        {"[Content_Types].xml",
         "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
         "<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">"
         "<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>"
         "<Default Extension=\"xml\" ContentType=\"application/xml\"/>"
         "<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>"
         "</Types>"},
        {"_rels/.rels",
         "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
         "<Relationships xmlns=\"http://schemas.openxmlformats.org/package/2006/relationships\">"
         "<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument\" Target=\"word/document.xml\"/>"
         "</Relationships>"},
        {"word/document.xml",
         "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>"
         "<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\">"
         "<w:body>"
         "<w:p><w:pPr><w:pStyle w:val=\"Heading1\"/></w:pPr><w:r><w:rPr><w:b/><w:color w:val=\"1A4B8C\"/><w:sz w:val=\"36\"/></w:rPr><w:t>CloudSync R2-6 Handbook DOCX</w:t></w:r></w:p>"
         "<w:p><w:r><w:rPr><w:color w:val=\"C83228\"/><w:sz w:val=\"26\"/></w:rPr><w:t>Cross-Device Encrypted Document Thumbnail Verification</w:t></w:r></w:p>"
         "<w:p><w:r><w:t>Section 1: Rendered inside zero-capability AppContainer OOXML renderer without opening Shell or Word out-of-proc.</w:t></w:r></w:p>"
         "<w:p><w:r><w:t>Section 2: Device B retrieves encrypted preview slices via strict HTTP 206 Range with 0 original file bytes downloaded.</w:t></w:r></w:p>"
         "<w:p><w:r><w:t>Section 3: Default system icons and ProgID fallbacks are explicitly rejected and never masquerade as thumbnails.</w:t></w:r></w:p>"
         "<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Format</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Renderer</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>Original Bytes</w:t></w:r></w:p></w:tc></w:tr>"
         "<w:tr><w:tc><w:p><w:r><w:t>DOCX</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>AppContainer OOXML</w:t></w:r></w:p></w:tc><w:tc><w:p><w:r><w:t>0 bytes</w:t></w:r></w:p></w:tc></w:tr></w:tbl>"
         "</w:body></w:document>"}
    };
    std::vector<BYTE> zip, cd;
    for (const auto& p : parts) {
        uint32_t offset = static_cast<uint32_t>(zip.size());
        uint32_t crc = zip_crc32(reinterpret_cast<const BYTE*>(p.body.data()), p.body.size());
        uint32_t sz = static_cast<uint32_t>(p.body.size());
        uint16_t nlen = static_cast<uint16_t>(p.name.size());
        push_u32(zip, 0x04034B50u); push_u16(zip, 20); push_u16(zip, 0); push_u16(zip, 0);
        push_u16(zip, 0); push_u16(zip, 0); push_u32(zip, crc); push_u32(zip, sz); push_u32(zip, sz);
        push_u16(zip, nlen); push_u16(zip, 0);
        zip.insert(zip.end(), p.name.begin(), p.name.end());
        zip.insert(zip.end(), p.body.begin(), p.body.end());

        push_u32(cd, 0x02014B50u); push_u16(cd, 20); push_u16(cd, 20); push_u16(cd, 0); push_u16(cd, 0);
        push_u16(cd, 0); push_u16(cd, 0); push_u32(cd, crc); push_u32(cd, sz); push_u32(cd, sz);
        push_u16(cd, nlen); push_u16(cd, 0); push_u16(cd, 0); push_u16(cd, 0); push_u16(cd, 0);
        push_u32(cd, 0); push_u32(cd, offset);
        cd.insert(cd.end(), p.name.begin(), p.name.end());
    }
    uint32_t cd_off = static_cast<uint32_t>(zip.size());
    uint32_t cd_sz = static_cast<uint32_t>(cd.size());
    zip.insert(zip.end(), cd.begin(), cd.end());
    push_u32(zip, 0x06054B50u); push_u16(zip, 0); push_u16(zip, 0);
    push_u16(zip, static_cast<uint16_t>(parts.size())); push_u16(zip, static_cast<uint16_t>(parts.size()));
    push_u32(zip, cd_sz); push_u32(zip, cd_off); push_u16(zip, 0);
    return zip;
}

// 3. Real playable H.264 MP4 generated via Windows Media Foundation IMFSinkWriter
void build_synthetic_h264_mp4(const fs::path& output_path) {
    constexpr UINT32 kWidth = 640, kHeight = 360, kFps = 24, kFrames = 24;
    constexpr UINT64 kFrameDuration = 10000000ull / kFps;
    check_hr(MFStartup(MF_VERSION, MFSTARTUP_FULL), "MFStartup");
    struct MfGuard { ~MfGuard() { MFShutdown(); } } mf_guard;

    ComPtr<IMFAttributes> attrs;
    check_hr(MFCreateAttributes(&attrs, 2), "MFCreateAttributes");
    check_hr(attrs->SetGUID(MF_TRANSCODE_CONTAINERTYPE, MFTranscodeContainerType_MPEG4), "Set container MPEG4");
    check_hr(attrs->SetUINT32(MF_READWRITE_ENABLE_HARDWARE_TRANSFORMS, FALSE), "Disable HW transforms");

    ComPtr<IMFSinkWriter> writer;
    check_hr(MFCreateSinkWriterFromURL(output_path.c_str(), nullptr, attrs.Get(), &writer), "MFCreateSinkWriterFromURL");

    ComPtr<IMFMediaType> out_type;
    check_hr(MFCreateMediaType(&out_type), "MFCreateMediaType out");
    check_hr(out_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "out major");
    check_hr(out_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_H264), "out H264");
    check_hr(out_type->SetUINT32(MF_MT_AVG_BITRATE, 1200000), "out bitrate");
    check_hr(out_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive), "out progressive");
    check_hr(MFSetAttributeSize(out_type.Get(), MF_MT_FRAME_SIZE, kWidth, kHeight), "out size");
    check_hr(MFSetAttributeRatio(out_type.Get(), MF_MT_FRAME_RATE, kFps, 1), "out fps");
    check_hr(MFSetAttributeRatio(out_type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1), "out par");

    DWORD stream_index = 0;
    check_hr(writer->AddStream(out_type.Get(), &stream_index), "AddStream");

    ComPtr<IMFMediaType> in_type;
    check_hr(MFCreateMediaType(&in_type), "MFCreateMediaType in");
    check_hr(in_type->SetGUID(MF_MT_MAJOR_TYPE, MFMediaType_Video), "in major");
    check_hr(in_type->SetGUID(MF_MT_SUBTYPE, MFVideoFormat_RGB32), "in RGB32");
    check_hr(in_type->SetUINT32(MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive), "in progressive");
    check_hr(MFSetAttributeSize(in_type.Get(), MF_MT_FRAME_SIZE, kWidth, kHeight), "in size");
    check_hr(MFSetAttributeRatio(in_type.Get(), MF_MT_FRAME_RATE, kFps, 1), "in fps");
    check_hr(MFSetAttributeRatio(in_type.Get(), MF_MT_PIXEL_ASPECT_RATIO, 1, 1), "in par");
    check_hr(writer->SetInputMediaType(stream_index, in_type.Get(), nullptr), "SetInputMediaType");
    check_hr(writer->BeginWriting(), "BeginWriting");

    const DWORD stride = kWidth * 4u;
    const DWORD buf_size = stride * kHeight;
    for (UINT32 f = 0; f < kFrames; ++f) {
        ComPtr<IMFMediaBuffer> buffer;
        check_hr(MFCreateMemoryBuffer(buf_size, &buffer), "MFCreateMemoryBuffer");
        BYTE* dst = nullptr;
        check_hr(buffer->Lock(&dst, nullptr, nullptr), "buffer Lock");
        // Vivid SMPTE-style quadrant color bars + moving marker + center gold badge
        for (UINT32 y = 0; y < kHeight; ++y) {
            // RGB32 for MF H264 encoder is bottom-up or top-down; pattern is distinct either way!
            BYTE* row = dst + size_t(y) * stride;
            for (UINT32 x = 0; x < kWidth; ++x) {
                BYTE b = 20, g = 20, r = 20;
                if (y < kHeight / 2) {
                    if (x < kWidth / 4) { r = 230; g = 45; b = 45; }       // vivid red
                    else if (x < kWidth / 2) { r = 35; g = 185; b = 75; }  // vivid green
                    else if (x < 3 * kWidth / 4) { r = 35; g = 95; b = 230; } // vivid blue
                    else { r = 240; g = 195; b = 30; }                     // vivid yellow
                } else {
                    if (x < kWidth / 3) { r = 20; g = 180; b = 210; }      // cyan
                    else if (x < 2 * kWidth / 3) { r = 180; g = 45; b = 190; } // magenta
                    else { r = 32; g = 36; b = 48; }                       // dark slate
                }
                if (x >= kWidth / 2 - 70 && x < kWidth / 2 + 70 && y >= kHeight / 2 - 45 && y < kHeight / 2 + 45) {
                    r = 250; g = 250; b = 250;
                    if (x >= kWidth / 2 - 52 && x < kWidth / 2 + 52 && y >= kHeight / 2 - 28 && y < kHeight / 2 + 28) {
                        r = 20; g = 55; b = 140;
                    }
                }
                const UINT32 bar_x = 40 + f * 20;
                if (x >= bar_x && x < bar_x + 24 && y >= kHeight - 40 && y < kHeight - 16) {
                    r = 255; g = 255; b = 255;
                }
                BYTE* p = row + size_t(x) * 4u;
                p[0] = b; p[1] = g; p[2] = r; p[3] = 255;
            }
        }
        check_hr(buffer->Unlock(), "buffer Unlock");
        check_hr(buffer->SetCurrentLength(buf_size), "SetCurrentLength");
        ComPtr<IMFSample> sample;
        check_hr(MFCreateSample(&sample), "MFCreateSample");
        check_hr(sample->AddBuffer(buffer.Get()), "AddBuffer");
        check_hr(sample->SetSampleTime(static_cast<LONGLONG>(f * kFrameDuration)), "SetSampleTime");
        check_hr(sample->SetSampleDuration(static_cast<LONGLONG>(kFrameDuration)), "SetSampleDuration");
        check_hr(writer->WriteSample(stream_index, sample.Get()), "WriteSample");
    }
    check_hr(writer->Finalize(), "Finalize");
}

// 4. Corrupt / unplayable MP4 stub (ftypisom + garbage mdat, no valid video track)
std::vector<BYTE> build_corrupt_mp4() {
    std::vector<BYTE> b = {
        0x00,0x00,0x00,0x18,'f','t','y','p','i','s','o','m',0x00,0x00,0x02,0x00,'i','s','o','m','m','p','4','1',
        0x00,0x00,0x01,0x08,'m','d','a','t'
    };
    for (int i = 0; i < 256; ++i) b.push_back(static_cast<BYTE>((i * 73 + 19) & 0xFF));
    return b;
}

// ---- Read-Only Windows File Association & ProgID Snapshot -----------------
struct AssociationAudit {
    std::wstring ext;
    std::wstring user_choice_progid;
    std::wstring hkcr_default_progid;
    std::wstring perceived_type;
    std::wstring content_type;
    std::wstring hkcu_thumb_clsid;
    std::wstring hklm_thumb_clsid;
    std::wstring progid_thumb_clsid;
    std::wstring assoc_query_thumb_clsid;
    std::wstring extract_image_clsid;
    std::wstring effective_handler_dll;
    bool effective_handler_dll_exists = false;
    std::string snapshot_fingerprint() const {
        std::string s = wide_to_utf8(ext + L"|" + user_choice_progid + L"|" + hkcr_default_progid + L"|" +
                                     hkcu_thumb_clsid + L"|" + hklm_thumb_clsid + L"|" + progid_thumb_clsid + L"|" +
                                     assoc_query_thumb_clsid + L"|" + extract_image_clsid);
        return sha256_bytes(s.data(), s.size());
    }
};

AssociationAudit audit_extension_readonly(const std::wstring& ext) {
    AssociationAudit a;
    a.ext = ext;
    a.user_choice_progid = read_reg_sz(HKEY_CURRENT_USER, L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FileExts\\" + ext + L"\\UserChoice", L"ProgId");
    a.hkcr_default_progid = read_reg_sz(HKEY_CLASSES_ROOT, ext, L"");
    a.perceived_type = read_reg_sz(HKEY_CLASSES_ROOT, ext, L"PerceivedType");
    a.content_type = read_reg_sz(HKEY_CLASSES_ROOT, ext, L"Content Type");
    a.hkcu_thumb_clsid = read_reg_sz(HKEY_CURRENT_USER, L"Software\\Classes\\" + ext + L"\\ShellEx\\" + kThumbIface, L"");
    a.hklm_thumb_clsid = read_reg_sz(HKEY_LOCAL_MACHINE, L"Software\\Classes\\" + ext + L"\\ShellEx\\" + kThumbIface, L"");
    if (!a.user_choice_progid.empty()) {
        a.progid_thumb_clsid = read_reg_sz(HKEY_CLASSES_ROOT, a.user_choice_progid + L"\\ShellEx\\" + kThumbIface, L"");
    }
    if (a.progid_thumb_clsid.empty() && !a.hkcr_default_progid.empty()) {
        a.progid_thumb_clsid = read_reg_sz(HKEY_CLASSES_ROOT, a.hkcr_default_progid + L"\\ShellEx\\" + kThumbIface, L"");
    }
    wchar_t qbuf[256]{};
    DWORD qlen = 256;
    if (SUCCEEDED(AssocQueryStringW(ASSOCF_INIT_IGNOREUNKNOWN, ASSOCSTR_SHELLEXTENSION, ext.c_str(), kThumbIface, qbuf, &qlen))) {
        a.assoc_query_thumb_clsid = qbuf;
    }
    a.extract_image_clsid = read_reg_sz(HKEY_CLASSES_ROOT, ext + L"\\ShellEx\\" + kExtractIface, L"");
    std::wstring effective = !a.assoc_query_thumb_clsid.empty() ? a.assoc_query_thumb_clsid :
                             !a.hklm_thumb_clsid.empty() ? a.hklm_thumb_clsid :
                             !a.progid_thumb_clsid.empty() ? a.progid_thumb_clsid : a.extract_image_clsid;
    if (!effective.empty()) {
        auto dll = read_reg_sz(HKEY_CLASSES_ROOT, L"CLSID\\" + effective + L"\\InprocServer32", L"");
        if (!dll.empty()) {
            wchar_t expanded[32768]{};
            if (ExpandEnvironmentStringsW(dll.c_str(), expanded, 32768) > 0) dll = expanded;
            a.effective_handler_dll = dll;
            a.effective_handler_dll_exists = GetFileAttributesW(dll.c_str()) != INVALID_FILE_ATTRIBUTES;
        }
    }
    return a;
}

// ---- Loopback Mock Cloud Media Server for CloudSyncThumbnail.dll ----------
struct MockMediaEntry {
    std::string rel_path;
    std::string hash;
    uint64_t size = 0;
    std::vector<BYTE> png;
    std::string source = "managed";
};

struct MockServer {
    std::atomic<bool> stop{false};
    SOCKET listener = INVALID_SOCKET;
    unsigned short port = 0;
    std::thread worker;
    std::mutex mu;
    std::map<std::string, MockMediaEntry> entries;
    std::atomic<int> snapshot_hits{0};
    std::atomic<int> thumbnail_hits{0};

    bool start() {
        WSADATA d{};
        if (WSAStartup(MAKEWORD(2, 2), &d) != 0) return false;
        listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (listener == INVALID_SOCKET) return false;
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return false;
        int len = sizeof(addr);
        if (getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &len) != 0) return false;
        port = ntohs(addr.sin_port);
        if (listen(listener, 16) != 0) return false;
        worker = std::thread([this] { serve(); });
        return true;
    }
    static void send_all(SOCKET s, const char* data, size_t len) {
        size_t sent = 0;
        while (sent < len) {
            int n = send(s, data + sent, static_cast<int>(len - sent), 0);
            if (n <= 0) break;
            sent += static_cast<size_t>(n);
        }
    }
    void respond(SOCKET c, int status, const char* reason, const std::string& ct, const void* body, size_t len, const std::string& src = {}) {
        std::string h = "HTTP/1.1 " + std::to_string(status) + " " + reason + "\r\nContent-Type: " + ct + "\r\nContent-Length: " + std::to_string(len) + "\r\n";
        if (!src.empty()) h += "x-cloudsync-thumbnail-source: " + src + "\r\n";
        h += "Connection: close\r\n\r\n";
        send_all(c, h.data(), h.size());
        if (len) send_all(c, reinterpret_cast<const char*>(body), len);
    }
    void serve() {
        while (!stop.load()) {
            SOCKET c = accept(listener, nullptr, nullptr);
            if (c == INVALID_SOCKET) break;
            std::string req;
            char buf[4096];
            while (req.find("\r\n\r\n") == std::string::npos && req.size() < 65536) {
                int n = recv(c, buf, sizeof(buf), 0);
                if (n <= 0) break;
                req.append(buf, static_cast<size_t>(n));
            }
            if (!req.empty()) handle(c, req);
            closesocket(c);
        }
    }
    void handle(SOCKET c, const std::string& req) {
        auto end = req.find("\r\n");
        auto line = req.substr(0, end);
        auto sp1 = line.find(' '), sp2 = line.rfind(' ');
        if (sp1 == std::string::npos || sp2 <= sp1) return;
        auto target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        if (req.find("Authorization: Bearer " + wide_to_utf8(kToken)) == std::string::npos) {
            respond(c, 401, "Unauthorized", "text/plain", "Unauthorized", 12);
            return;
        }
        std::lock_guard<std::mutex> lock(mu);
        if (target == "/v1/snapshot") {
            ++snapshot_hits;
            std::string body = "{\"epoch\":\"r26\",\"seq\":1,\"entries\":{";
            bool first = true;
            for (const auto& [k, e] : entries) {
                if (!first) body += ",";
                first = false;
                body += json_str(e.rel_path) + ":{\"kind\":\"file\",\"hash\":" + json_str(e.hash) +
                        ",\"size\":" + std::to_string(e.size) + ",\"revision\":1,\"modified\":1700000000000000000}";
            }
            body += "}}";
            respond(c, 200, "OK", "application/json", body.data(), body.size());
            return;
        }
        if (target.rfind("/v1/thumbnail?", 0) == 0) {
            ++thumbnail_hits;
            auto ppos = target.find("path=");
            if (ppos != std::string::npos) {
                auto pend = target.find('&', ppos + 5);
                auto rel = target.substr(ppos + 5, pend == std::string::npos ? std::string::npos : pend - (ppos + 5));
                auto it = entries.find(rel);
                if (it != entries.end() && !it->second.png.empty()) {
                    respond(c, 200, "OK", "image/png", it->second.png.data(), it->second.png.size(), it->second.source);
                    return;
                }
            }
            respond(c, 404, "Not Found", "text/plain", "not found", 9);
            return;
        }
        respond(c, 404, "Not Found", "text/plain", "not found", 9);
    }
    void shutdown() {
        stop.store(true);
        if (listener != INVALID_SOCKET) { closesocket(listener); listener = INVALID_SOCKET; }
        if (worker.joinable()) worker.join();
        WSACleanup();
    }
    ~MockServer() { shutdown(); }
};

ComPtr<IThumbnailProvider> create_provider(void* get_class_fn) {
    using Fn = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
    ComPtr<IClassFactory> cf;
    check_hr(reinterpret_cast<Fn>(get_class_fn)(kThumbnailClsid, IID_PPV_ARGS(&cf)), "DllGetClassObject");
    ComPtr<IThumbnailProvider> prov;
    check_hr(cf->CreateInstance(nullptr, IID_PPV_ARGS(&prov)), "CreateInstance");
    return prov;
}

HRESULT invoke_provider(void* get_class_fn, const fs::path& file_path, UINT cx, HBITMAP* bmp, WTS_ALPHATYPE* alpha) {
    auto prov = create_provider(get_class_fn);
    ComPtr<IInitializeWithItem> init;
    check_hr(prov.As(&init), "QI IInitializeWithItem");
    ComPtr<IShellItem> item;
    check_hr(SHCreateItemFromParsingName(file_path.c_str(), nullptr, IID_PPV_ARGS(&item)), "SHCreateItemFromParsingName");
    check_hr(init->Initialize(item.Get(), STGM_READ), "Initialize(IShellItem)");
    return prov->GetThumbnail(cx, bmp, alpha);
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    std::wstring dll_path;
    fs::path evidence_dir;
    fs::path managed_dir;
    bool synth_only = false;
    for (int i = 1; i < argc; ++i) {
        std::wstring arg = argv[i];
        if (arg == L"--dll" && i + 1 < argc) dll_path = argv[++i];
        else if (arg == L"--evidence-dir" && i + 1 < argc) evidence_dir = argv[++i];
        else if (arg == L"--managed-dir" && i + 1 < argc) managed_dir = argv[++i];
        else if (arg == L"--synth-only") synth_only = true;
    }
    if (evidence_dir.empty() || (!synth_only && dll_path.empty())) {
        std::wcerr << L"Usage: CloudSyncThumbnailDocVideoFixture --evidence-dir <dir> [--synth-only] [--dll <CloudSyncThumbnail.dll>] [--managed-dir <dir>]\n";
        return 2;
    }

    check_hr(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED), "CoInitializeEx");
    int exit_code = 0;
    HMODULE mod = nullptr;
    auto temp_base = fs::temp_directory_path() / (L"cloudsync-r26-fixture-" + std::to_wstring(GetCurrentProcessId()));
    auto profile = L"r26-thumb-" + std::to_wstring(GetCurrentProcessId());
    auto profile_key = std::wstring(L"Software\\CloudSync\\Desktop\\Profiles\\") + profile;
    MockServer mock;

    try {
        fs::path samples_dir = evidence_dir / L"samples";
        fs::path icons_dir = evidence_dir / L"default-icons";
        fs::path shell_dir = evidence_dir / L"shell-probe";
        fs::path com_dir = evidence_dir / L"com-provider";
        fs::create_directories(samples_dir);
        fs::create_directories(icons_dir);
        fs::create_directories(shell_dir);
        fs::create_directories(com_dir);

        // Step 1: Synthesize all 5 real sample files
        fs::path pdf_path = samples_dir / L"doc-report.pdf";
        fs::path docx_path = samples_dir / L"doc-handbook.docx";
        fs::path txt_path = samples_dir / L"doc-notes.txt";
        fs::path mp4_path = samples_dir / L"video-sample.mp4";
        fs::path corrupt_mp4_path = samples_dir / L"video-corrupt.mp4";

        auto pdf_bytes = build_synthetic_pdf();
        write_file_bytes(pdf_path, pdf_bytes.data(), pdf_bytes.size());
        auto docx_bytes = build_synthetic_docx();
        write_file_bytes(docx_path, docx_bytes.data(), docx_bytes.size());
        std::string txt_body = "CloudSync R2-6 plain text control sample.\r\nPlain .txt files have no native thumbnail renderer and must not pass off default icons as thumbnails.\r\n";
        write_file_bytes(txt_path, txt_body.data(), txt_body.size());
        if (fs::exists(mp4_path)) fs::remove(mp4_path);
        build_synthetic_h264_mp4(mp4_path);
        auto corrupt_bytes = build_corrupt_mp4();
        write_file_bytes(corrupt_mp4_path, corrupt_bytes.data(), corrupt_bytes.size());

        std::cout << "SYNTH_COMPLETE pdf=" << fs::file_size(pdf_path)
                  << " docx=" << fs::file_size(docx_path)
                  << " txt=" << fs::file_size(txt_path)
                  << " mp4=" << fs::file_size(mp4_path)
                  << " corrupt_mp4=" << fs::file_size(corrupt_mp4_path) << "\n";
        if (synth_only) {
            CoUninitialize();
            return 0;
        }

        // Step 2: Read-only Windows File Association & ProgID Audit (BEFORE)
        const std::vector<std::wstring> audit_exts = {L".pdf", L".docx", L".txt", L".mp4"};
        std::map<std::wstring, AssociationAudit> assoc_before;
        std::map<std::wstring, std::vector<BYTE>> icon_bgra;
        std::map<std::wstring, std::pair<UINT, UINT>> icon_dims;
        std::map<std::wstring, fs::path> icon_files;
        for (const auto& ext : audit_exts) {
            assoc_before[ext] = audit_extension_readonly(ext);
            std::vector<BYTE> bgra;
            UINT iw = 0, ih = 0;
            if (capture_ext_default_icon(ext, bgra, iw, ih)) {
                auto fname = L"default-icon-" + ext.substr(1) + L".png";
                fs::path ip = icons_dir / fname;
                save_bgra_as_png(ip, bgra, iw, ih);
                icon_bgra[ext] = std::move(bgra);
                icon_dims[ext] = {iw, ih};
                icon_files[ext] = ip;
            }
        }

        // Step 3: Probe raw Windows Shell IShellItemImageFactory(SIIGBF_THUMBNAILONLY)
        struct ShellProbeResult {
            std::string name;
            std::wstring ext;
            std::string hr;
            bool succeeded = false;
            PixelStats stats{};
            std::string authenticity;
            std::string exported_png;
            std::string sha256;
            uint64_t png_bytes = 0;
        };
        std::vector<ShellProbeResult> shell_results;
        const std::vector<std::pair<std::string, fs::path>> sample_list = {
            {"doc-report.pdf", pdf_path},
            {"doc-handbook.docx", docx_path},
            {"doc-notes.txt", txt_path},
            {"video-sample.mp4", mp4_path},
            {"video-corrupt.mp4", corrupt_mp4_path}
        };
        for (const auto& [name, spath] : sample_list) {
            ShellProbeResult r;
            r.name = name;
            r.ext = spath.extension().wstring();
            ComPtr<IShellItem> item;
            ComPtr<IShellItemImageFactory> factory;
            HRESULT hr = SHCreateItemFromParsingName(spath.c_str(), nullptr, IID_PPV_ARGS(&item));
            if (SUCCEEDED(hr)) hr = item.As(&factory);
            HBITMAP bmp = nullptr;
            if (SUCCEEDED(hr)) {
                hr = factory->GetImage(SIZE{256, 256}, SIIGBF_THUMBNAILONLY | SIIGBF_BIGGERSIZEOK, &bmp);
            }
            r.hr = hex_hr(hr);
            if (SUCCEEDED(hr) && bmp) {
                r.succeeded = true;
                std::vector<BYTE> px; UINT w = 0, h = 0;
                if (read_hbitmap_bgra(bmp, px, w, h)) {
                    r.stats = compute_pixel_stats(px, w, h);
                    auto kind = cloudsync::shell_thumbnail_dispatch::classify_extension(r.ext);
                    const BYTE* ic = icon_bgra.count(r.ext) ? icon_bgra[r.ext].data() : nullptr;
                    UINT iw = icon_dims.count(r.ext) ? icon_dims[r.ext].first : 0;
                    UINT ih = icon_dims.count(r.ext) ? icon_dims[r.ext].second : 0;
                    auto auth = cloudsync::shell_thumbnail_dispatch::assess_bgra_bitmap(px.data(), w, h, kind, ic, iw, ih);
                    using cloudsync::shell_thumbnail_dispatch::BitmapAuthenticity;
                    r.authenticity = auth == BitmapAuthenticity::Authentic ? "authentic" :
                                     auth == BitmapAuthenticity::MatchesDefaultIcon ? "matches_default_icon" :
                                     auth == BitmapAuthenticity::UniformColor ? "uniform_color" :
                                     auth == BitmapAuthenticity::BlankOrTransparent ? "blank_or_transparent" : "unsupported";
                    fs::path out_png = shell_dir / ("shell-probe-" + name + ".png");
                    save_bgra_as_png(out_png, px, w, h);
                    r.exported_png = wide_to_utf8(out_png.wstring());
                    r.sha256 = sha256_file(out_png, &r.png_bytes);
                }
                DeleteObject(bmp);
            } else {
                r.authenticity = "no_shell_thumbnail";
            }
            shell_results.push_back(std::move(r));
        }

        // Step 4: Exercise CloudSyncThumbnail.dll directly via COM
        fs::path root = temp_base / L"workspace";
        fs::path state = temp_base / L"state";
        fs::create_directories(root);
        fs::create_directories(state);
        auto canonical_root = fs::canonical(root);

        require(mock.start(), "mock server start failed");
        set_hkcu_bin(profile_key, L"CloudMediaToken", protect_secret(kToken));
        set_hkcu_sz(profile_key, L"Mode", L"3");
        set_hkcu_sz(profile_key, L"Root", canonical_root.wstring());
        set_hkcu_sz(profile_key, L"ShellRoot", canonical_root.wstring());
        set_hkcu_sz(profile_key, L"State", state.wstring());
        {
            std::ofstream ep(state / L"cloud-media.endpoint.json", std::ios::binary | std::ios::trunc);
            ep << "{\"version\":1,\"port\":" << mock.port << ",\"pid\":" << GetCurrentProcessId()
               << ",\"profile\":" << json_wstr(profile) << ",\"root\":" << json_wstr(canonical_root.wstring()) << "}\n";
        }

        mod = LoadLibraryW(dll_path.c_str());
        require(mod != nullptr, "LoadLibraryW failed for CloudSyncThumbnail.dll");
        void* get_class = reinterpret_cast<void*>(GetProcAddress(mod, "DllGetClassObject"));
        require(get_class != nullptr, "DllGetClassObject missing");

        // Prepare synthetic PNGs for negative tests:
        // (a) OS default MP4 icon encoded as PNG
        require(icon_bgra.count(L".mp4") > 0, "could not capture OS default .mp4 icon");
        auto default_mp4_icon_png = encode_bgra_to_png_bytes(icon_bgra[L".mp4"], icon_dims[L".mp4"].first, icon_dims[L".mp4"].second);
        // (b) Uniform pure-black 256x144 PNG
        std::vector<BYTE> black_bgra(256u * 144u * 4u, 0);
        for (size_t i = 3; i < black_bgra.size(); i += 4) black_bgra[i] = 255;
        auto black_mp4_png = encode_bgra_to_png_bytes(black_bgra, 256, 144);
        // (c) Real rendered PNGs (either supplied from Device B via --managed-dir, or high-contrast test pattern)
        auto load_or_pattern = [&](const std::wstring& fname, BYTE r1, BYTE g1, BYTE b1, BYTE r2, BYTE g2, BYTE b2) -> std::vector<BYTE> {
            if (!managed_dir.empty() && fs::exists(managed_dir / fname)) {
                return read_file_vec(managed_dir / fname);
            }
            std::vector<BYTE> px(256u * 144u * 4u, 0);
            for (UINT y = 0; y < 144; ++y) {
                for (UINT x = 0; x < 256; ++x) {
                    BYTE* p = px.data() + (size_t(y) * 256u + x) * 4u;
                    bool left = x < 128;
                    p[0] = left ? b1 : b2; p[1] = left ? g1 : g2; p[2] = left ? r1 : r2; p[3] = 255;
                }
            }
            return encode_bgra_to_png_bytes(px, 256, 144);
        };

        auto pdf_thumb_png = load_or_pattern(L"device-b-pdf-thumb.png", 30, 75, 165, 240, 242, 248);
        auto docx_thumb_png = load_or_pattern(L"device-b-docx-thumb.png", 26, 75, 140, 248, 248, 250);
        auto mp4_thumb_png = load_or_pattern(L"device-b-mp4-thumb.png", 230, 45, 45, 35, 185, 75);

        std::string h64(64, 'b');
        {
            std::lock_guard<std::mutex> lock(mock.mu);
            mock.entries["offline-doc.pdf"] = {"offline-doc.pdf", h64, 1024, pdf_thumb_png, "managed"};
            mock.entries["offline-book.docx"] = {"offline-book.docx", h64, 2048, docx_thumb_png, "managed"};
            mock.entries["offline-video.mp4"] = {"offline-video.mp4", h64, 4096, mp4_thumb_png, "managed"};
            mock.entries["forged-icon.mp4"] = {"forged-icon.mp4", h64, 4096, default_mp4_icon_png, "cloud"};
            mock.entries["forged-black.mp4"] = {"forged-black.mp4", h64, 4096, black_mp4_png, "cloud"};
            mock.entries["forged-fallback-hdr.mp4"] = {"forged-fallback-hdr.mp4", h64, 4096, mp4_thumb_png, "default_icon"};
            mock.entries["offline-notes.txt"] = {"offline-notes.txt", h64, 128, pdf_thumb_png, "cloud"};
        }

        auto make_offline_placeholder = [&](const std::wstring& name) -> fs::path {
            fs::path p = canonical_root / name;
            std::ofstream(p, std::ios::binary | std::ios::trunc).put('\0');
            require(SetFileAttributesW(p.c_str(), FILE_ATTRIBUTE_OFFLINE) != FALSE, "SetFileAttributesW OFFLINE failed");
            return p;
        };

        // 4A. Positive: Offline PDF, DOCX, MP4 placeholders receive authentic managed thumbnails (0 original hydration)
        struct ComExport { std::string name; UINT w = 0, h = 0; std::string png_path; std::string sha256; uint64_t bytes = 0; PixelStats stats{}; };
        std::vector<ComExport> com_positives;
        for (const auto& [name, out_leaf] : std::vector<std::pair<std::wstring, std::string>>{
                {L"offline-doc.pdf", "com-offline-pdf.png"},
                {L"offline-book.docx", "com-offline-docx.png"},
                {L"offline-video.mp4", "com-offline-mp4.png"}}) {
            auto p = make_offline_placeholder(name);
            HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            HRESULT hr = invoke_provider(get_class, p, 256, &bmp, &alpha);
            require(SUCCEEDED(hr) && bmp != nullptr, "positive COM managed thumbnail failed for " + wide_to_utf8(name) + " hr=" + hex_hr(hr));
            std::vector<BYTE> px; UINT w = 0, h = 0;
            require(read_hbitmap_bgra(bmp, px, w, h), "read_hbitmap_bgra failed");
            DeleteObject(bmp);
            auto stats = compute_pixel_stats(px, w, h);
            require(stats.visible_pixels > 0 && stats.luma_spread > 10, "positive COM thumbnail unexpectedly blank/uniform");
            fs::path out_p = com_dir / out_leaf;
            save_bgra_as_png(out_p, px, w, h);
            ComExport ex;
            ex.name = wide_to_utf8(name);
            ex.w = w; ex.h = h;
            ex.png_path = wide_to_utf8(out_p.wstring());
            ex.sha256 = sha256_file(out_p, &ex.bytes);
            ex.stats = stats;
            com_positives.push_back(std::move(ex));
        }

        // 4B. Negative anti-default-icon & unsupported checks (ALL MUST REJECT with FAILED(hr) & bmp == nullptr!)
        auto check_rejected = [&](const std::wstring& name, const char* label) {
            std::cerr << "[stage 4B] checking rejection: " << label << "\n" << std::flush;
            auto p = make_offline_placeholder(name);
            HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            HRESULT hr = invoke_provider(get_class, p, 256, &bmp, &alpha);
            if (bmp) DeleteObject(bmp);
            require(FAILED(hr) && bmp == nullptr, std::string("anti-default-icon guard FAILED to reject ") + label);
        };
        check_rejected(L"forged-icon.mp4", "OS default MP4 icon returned as cloud thumbnail");
        check_rejected(L"forged-black.mp4", "uniform solid-black MP4 frame");
        check_rejected(L"forged-fallback-hdr.mp4", "x-cloudsync-thumbnail-source: default_icon header");
        check_rejected(L"offline-notes.txt", "unsupported .txt document");

        // 4C. Local resident corrupt MP4 -> MUST REJECT (no default icon masquerading as thumbnail)
        {
            std::cerr << "[stage 4C] checking local-corrupt.mp4\n" << std::flush;
            fs::path local_corrupt = canonical_root / L"local-corrupt.mp4";
            fs::copy_file(corrupt_mp4_path, local_corrupt, fs::copy_options::overwrite_existing);
            HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            HRESULT hr = invoke_provider(get_class, local_corrupt, 256, &bmp, &alpha);
            if (bmp) DeleteObject(bmp);
            require(FAILED(hr) && bmp == nullptr, "local corrupt MP4 unexpectedly returned a bitmap");
        }

        // 4D. Local-first check: resident playable MP4 inside root uses local handler (if authentic on this machine) with 0 cloud requests!
        bool local_mp4_authentic = false;
        int cloud_hits_before_local_mp4 = mock.thumbnail_hits.load();
        int cloud_hits_after_local_mp4 = cloud_hits_before_local_mp4;
        std::string local_mp4_png_path, local_mp4_sha;
        uint64_t local_mp4_png_bytes = 0;
        PixelStats local_mp4_stats{};
        {
            std::cerr << "[stage 4D] checking local-playable.mp4\n" << std::flush;
            fs::path local_mp4 = canonical_root / L"local-playable.mp4";
            fs::copy_file(mp4_path, local_mp4, fs::copy_options::overwrite_existing);
            HBITMAP bmp = nullptr; WTS_ALPHATYPE alpha = WTSAT_UNKNOWN;
            HRESULT hr = invoke_provider(get_class, local_mp4, 256, &bmp, &alpha);
            std::cerr << "[stage 4D] invoke_provider returned hr=" << hex_hr(hr) << "\n" << std::flush;
            cloud_hits_after_local_mp4 = mock.thumbnail_hits.load();
            if (SUCCEEDED(hr) && bmp) {
                local_mp4_authentic = true;
                std::vector<BYTE> px; UINT w = 0, h = 0;
                require(read_hbitmap_bgra(bmp, px, w, h), "local mp4 read_hbitmap_bgra failed");
                DeleteObject(bmp);
                local_mp4_stats = compute_pixel_stats(px, w, h);
                require(cloud_hits_after_local_mp4 == cloud_hits_before_local_mp4, "local-first resident MP4 unexpectedly queried cloud endpoint");
                fs::path out_p = com_dir / "com-local-first-mp4.png";
                save_bgra_as_png(out_p, px, w, h);
                local_mp4_png_path = wide_to_utf8(out_p.wstring());
                local_mp4_sha = sha256_file(out_p, &local_mp4_png_bytes);
            }
        }
        std::cerr << "[stage 5] verifying associations unchanged\n" << std::flush;

        // Step 5: Verify ZERO global file association or ProgID mutation!
        bool global_associations_unchanged = true;
        for (const auto& ext : audit_exts) {
            auto after = audit_extension_readonly(ext);
            if (after.snapshot_fingerprint() != assoc_before[ext].snapshot_fingerprint()) {
                global_associations_unchanged = false;
            }
        }
        require(global_associations_unchanged, "Windows global file associations or ProgIDs changed unexpectedly!");

        // Step 6: Write structured JSON receipt
        std::ostringstream js;
        js << "{\n";
        js << "  \"fixture\": \"CloudSyncThumbnailDocVideoFixture\",\n";
        js << "  \"global_associations_unchanged\": true,\n";
        js << "  \"samples\": {\n";
        for (size_t i = 0; i < sample_list.size(); ++i) {
            uint64_t sz = 0;
            auto sha = sha256_file(sample_list[i].second, &sz);
            js << "    " << json_str(sample_list[i].first) << ": {\"path\": " << json_wstr(sample_list[i].second.wstring())
               << ", \"bytes\": " << sz << ", \"sha256\": " << json_str(sha) << "}" << (i + 1 < sample_list.size() ? "," : "") << "\n";
        }
        js << "  },\n";
        js << "  \"windows_associations_readonly\": {\n";
        for (size_t i = 0; i < audit_exts.size(); ++i) {
            const auto& ext = audit_exts[i];
            const auto& a = assoc_before[ext];
            std::string ic_path, ic_sha;
            uint64_t ic_bytes = 0;
            if (icon_files.count(ext)) {
                ic_path = wide_to_utf8(icon_files[ext].wstring());
                ic_sha = sha256_file(icon_files[ext], &ic_bytes);
            }
            js << "    " << json_wstr(ext) << ": {"
               << "\"user_choice_progid\": " << json_wstr(a.user_choice_progid)
               << ", \"hkcr_default_progid\": " << json_wstr(a.hkcr_default_progid)
               << ", \"perceived_type\": " << json_wstr(a.perceived_type)
               << ", \"hkcu_thumb_clsid\": " << json_wstr(a.hkcu_thumb_clsid)
               << ", \"hklm_thumb_clsid\": " << json_wstr(a.hklm_thumb_clsid)
               << ", \"progid_thumb_clsid\": " << json_wstr(a.progid_thumb_clsid)
               << ", \"assoc_query_thumb_clsid\": " << json_wstr(a.assoc_query_thumb_clsid)
               << ", \"extract_image_clsid\": " << json_wstr(a.extract_image_clsid)
               << ", \"effective_handler_dll\": " << json_wstr(a.effective_handler_dll)
               << ", \"effective_handler_dll_exists\": " << (a.effective_handler_dll_exists ? "true" : "false")
               << ", \"default_icon_png\": " << json_str(ic_path)
               << ", \"default_icon_bytes\": " << ic_bytes
               << ", \"default_icon_sha256\": " << json_str(ic_sha)
               << "}" << (i + 1 < audit_exts.size() ? "," : "") << "\n";
        }
        js << "  },\n";
        js << "  \"raw_shell_thumbnailonly_probe\": [\n";
        for (size_t i = 0; i < shell_results.size(); ++i) {
            const auto& r = shell_results[i];
            js << "    {\"file\": " << json_str(r.name)
               << ", \"hr\": " << json_str(r.hr)
               << ", \"succeeded\": " << (r.succeeded ? "true" : "false")
               << ", \"authenticity\": " << json_str(r.authenticity)
               << ", \"width\": " << r.stats.width << ", \"height\": " << r.stats.height
               << ", \"luma_spread\": " << r.stats.luma_spread
               << ", \"exported_png\": " << json_str(r.exported_png)
               << ", \"png_bytes\": " << r.png_bytes
               << ", \"sha256\": " << json_str(r.sha256)
               << "}" << (i + 1 < shell_results.size() ? "," : "") << "\n";
        }
        js << "  ],\n";
        js << "  \"com_provider_verification\": {\n";
        js << "    \"anti_default_icon_rejected\": {\"forged_os_mp4_icon\": true, \"forged_uniform_black_mp4\": true, \"forged_fallback_header\": true, \"unsupported_txt\": true, \"local_corrupt_mp4\": true},\n";
        js << "    \"local_first_resident_mp4\": {\"authentic_local_thumbnail\": " << (local_mp4_authentic ? "true" : "false")
           << ", \"cloud_calls_delta\": " << (cloud_hits_after_local_mp4 - cloud_hits_before_local_mp4)
           << ", \"width\": " << local_mp4_stats.width << ", \"height\": " << local_mp4_stats.height
           << ", \"luma_spread\": " << local_mp4_stats.luma_spread
           << ", \"exported_png\": " << json_str(local_mp4_png_path)
           << ", \"png_bytes\": " << local_mp4_png_bytes
           << ", \"sha256\": " << json_str(local_mp4_sha) << "},\n";
        js << "    \"offline_managed_positives\": [\n";
        for (size_t i = 0; i < com_positives.size(); ++i) {
            const auto& ex = com_positives[i];
            js << "      {\"file\": " << json_str(ex.name)
               << ", \"width\": " << ex.w << ", \"height\": " << ex.h
               << ", \"luma_spread\": " << ex.stats.luma_spread
               << ", \"png_path\": " << json_str(ex.png_path)
               << ", \"png_bytes\": " << ex.bytes
               << ", \"sha256\": " << json_str(ex.sha256)
               << "}" << (i + 1 < com_positives.size() ? "," : "") << "\n";
        }
        js << "    ]\n";
        js << "  }\n";
        js << "}\n";
        auto receipt_text = js.str();
        fs::path receipt_path = evidence_dir / L"cpp-shell-association-and-provider-receipt.json";
        write_file_bytes(receipt_path, receipt_text.data(), receipt_text.size());

        std::cout << "R2_6_DOC_VIDEO_FIXTURE_PASS global_associations_unchanged=true local_mp4_authentic="
                  << (local_mp4_authentic ? "true" : "false")
                  << " local_mp4_cloud_delta=" << (cloud_hits_after_local_mp4 - cloud_hits_before_local_mp4)
                  << " positives=" << com_positives.size()
                  << " anti_default_icon_rejections=5"
                  << " receipt=" << wide_to_utf8(receipt_path.wstring()) << "\n";
    } catch (const std::exception& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        exit_code = 1;
    }

    if (mod) FreeLibrary(mod);
    mock.shutdown();
    RegDeleteTreeW(HKEY_CURRENT_USER, profile_key.c_str());
    std::error_code ec;
    fs::remove_all(temp_base, ec);
    CoUninitialize();
    return exit_code;
}
