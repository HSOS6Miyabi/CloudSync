#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <optional>
#include <string_view>

namespace cloudsync::shell_thumbnail_dispatch {
// Only a successful non-pending extraction transfers ownership to its caller.
// A partial bitmap returned on a retry/failure remains ours to dispose.
enum class ExtractAttempt { accepted,retry,failed };
template<class Bitmap,class Dispose>
ExtractAttempt extract_attempt(bool pending,bool succeeded,Bitmap bitmap,Dispose dispose){
    if(!pending&&succeeded&&bitmap)return ExtractAttempt::accepted;
    if(bitmap)dispose(bitmap);
    return pending?ExtractAttempt::retry:ExtractAttempt::failed;
}
// Metadata from the same no-data-access handle that established residency.
// This sampled identity/version check is not a content hash.
struct ResidentWitness {
    std::uint64_t volume,file_index,extent,last_write;
    bool operator==(const ResidentWitness& b) const {
        return volume==b.volume&&file_index==b.file_index&&extent==b.extent&&last_write==b.last_write;
    }
};
// A decoder may complete after its verified local item became unavailable.
template<class Bitmap,class Observe,class Dispose>
bool accept_local_bitmap(bool strict,Bitmap& bitmap,Observe observe,Dispose dispose){
    if(!bitmap)return false;
    if(!strict||observe())return true;
    dispose(bitmap);bitmap={};return false;
}
// A local-first attempt is allowed only while fresh metadata continues to
// describe a resident item. Once that observation is lost, do not resume the
// same local chain. Old delegation for other providers is unchanged.
class LocalAttemptFence {
    bool initially_resident_,blocked_=false;
public:
    explicit LocalAttemptFence(bool initially_resident):initially_resident_(initially_resident){}
    bool blocked() const {return blocked_;}
    template<class Observe> bool still_resident(Observe observe){
        if(!initially_resident_||blocked_)return false;
        if(!observe())blocked_=true;
        return !blocked_;
    }
    template<class Observe> bool allow(Observe observe){
        return !initially_resident_||still_resident(observe);
    }
    template<class Observe,class Attempt> bool attempt(Observe observe,Attempt perform){
        return allow(observe)&&perform();
    }
};
// Preserve the existing fallback when no saved original is usable. The new
// second attempt after a valid original fails requires a distinct saved
// fallback and a fresh local-residency observation. No handler discovery here.
template<class Handler,class Attempt,class Same,class Resident>
bool try_saved_handlers(const std::optional<Handler>& original,const std::optional<Handler>& fallback,
                        Attempt attempt,Same same,Resident resident){
    if(original&&attempt(*original))return true;
    if(!fallback)return false;
    if(original&&(same(*original,*fallback)||!resident()))return false;
    return attempt(*fallback);
}

enum class MediaKind { Image, Video, Document, Unsupported };

namespace detail {
constexpr wchar_t ascii_lower(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c - L'A' + L'a') : c;
}
constexpr bool equals_ascii_ci(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (ascii_lower(a[i]) != ascii_lower(b[i])) return false;
    }
    return true;
}
constexpr std::wstring_view trim_ascii_ws(std::wstring_view v) noexcept {
    auto is_ws = [](wchar_t c) { return c == L' ' || c == L'\t' || c == L'\r' || c == L'\n'; };
    while (!v.empty() && is_ws(v.front())) v.remove_prefix(1);
    while (!v.empty() && is_ws(v.back())) v.remove_suffix(1);
    return v;
}
inline std::uint32_t abs_diff(std::uint32_t a, std::uint32_t b) noexcept {
    return a > b ? a - b : b - a;
}
struct GridCell {
    std::uint32_t b = 0, g = 0, r = 0, a = 0;
};
constexpr std::uint32_t kSigGrid = 16;
inline bool compute_signature_grid(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                   std::uint32_t x0, std::uint32_t y0, std::uint32_t bw, std::uint32_t bh,
                                   std::array<GridCell, kSigGrid * kSigGrid>& out) noexcept {
    if (!bgra || !width || !height || !bw || !bh || x0 + bw > width || y0 + bh > height) return false;
    for (std::uint32_t gy = 0; gy < kSigGrid; ++gy) {
        const std::uint32_t sy0 = y0 + (gy * bh) / kSigGrid;
        const std::uint32_t sy1 = std::max(sy0 + 1u, y0 + ((gy + 1u) * bh) / kSigGrid);
        for (std::uint32_t gx = 0; gx < kSigGrid; ++gx) {
            const std::uint32_t sx0 = x0 + (gx * bw) / kSigGrid;
            const std::uint32_t sx1 = std::max(sx0 + 1u, x0 + ((gx + 1u) * bw) / kSigGrid);
            std::uint64_t sb = 0, sg = 0, sr = 0, sa = 0, count = 0;
            for (std::uint32_t y = sy0; y < sy1 && y < height; ++y) {
                const std::uint8_t* row = bgra + static_cast<size_t>(y) * width * 4u;
                for (std::uint32_t x = sx0; x < sx1 && x < width; ++x) {
                    const std::uint8_t* p = row + static_cast<size_t>(x) * 4u;
                    sb += p[0]; sg += p[1]; sr += p[2]; sa += p[3];
                    ++count;
                }
            }
            auto& cell = out[gy * kSigGrid + gx];
            if (count) {
                cell.b = static_cast<std::uint32_t>(sb / count);
                cell.g = static_cast<std::uint32_t>(sg / count);
                cell.r = static_cast<std::uint32_t>(sr / count);
                cell.a = static_cast<std::uint32_t>(sa / count);
            } else {
                cell = {};
            }
        }
    }
    return true;
}
inline std::uint32_t grid_mad_x100(const std::array<GridCell, kSigGrid * kSigGrid>& a,
                                   const std::array<GridCell, kSigGrid * kSigGrid>& b) noexcept {
    std::uint64_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff += abs_diff(a[i].b, b[i].b);
        diff += abs_diff(a[i].g, b[i].g);
        diff += abs_diff(a[i].r, b[i].r);
        diff += abs_diff(a[i].a, b[i].a);
    }
    return static_cast<std::uint32_t>((diff * 100u) / (a.size() * 4u));
}
inline bool visible_bbox(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                         std::uint32_t& x0, std::uint32_t& y0, std::uint32_t& bw, std::uint32_t& bh) noexcept {
    std::uint32_t min_x = width, min_y = height, max_x = 0, max_y = 0;
    bool found = false;
    for (std::uint32_t y = 0; y < height; ++y) {
        const std::uint8_t* row = bgra + static_cast<size_t>(y) * width * 4u;
        for (std::uint32_t x = 0; x < width; ++x) {
            if (row[static_cast<size_t>(x) * 4u + 3u] > 16u) {
                if (x < min_x) min_x = x;
                if (y < min_y) min_y = y;
                if (x > max_x) max_x = x;
                if (y > max_y) max_y = y;
                found = true;
            }
        }
    }
    if (!found) return false;
    x0 = min_x; y0 = min_y;
    bw = max_x - min_x + 1u;
    bh = max_y - min_y + 1u;
    return true;
}
// Single-pass branchless-fast-path integer scan for >= 16x16 bitmaps: computes
// visibility, RGB spread, visible bounding box (alpha > 16), and the full 16x16
// signature grid in one sequential memory pass. Opaque and fully-transparent
// 16-column segments stay completely branchless so MSVC auto-vectorizes them;
// only mixed-alpha border segments run exact per-pixel alpha classification,
// guaranteeing bit-for-bit identical output to separate passes.
inline void single_pass_full_scan(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                  std::uint64_t& out_visible,
                                  std::uint8_t& min_b, std::uint8_t& min_g, std::uint8_t& min_r,
                                  std::uint8_t& max_b, std::uint8_t& max_g, std::uint8_t& max_r,
                                  bool& out_has_bbox,
                                  std::uint32_t& out_bx0, std::uint32_t& out_by0,
                                  std::uint32_t& out_bw, std::uint32_t& out_bh,
                                  std::array<GridCell, kSigGrid * kSigGrid>& out_full_grid) noexcept {
    std::uint32_t sx[kSigGrid + 1]{};
    std::uint32_t sy[kSigGrid + 1]{};
    for (std::uint32_t g = 0; g <= kSigGrid; ++g) {
        sx[g] = (g * width) / kSigGrid;
        sy[g] = (g * height) / kSigGrid;
    }
    std::uint64_t visible = 0;
    std::uint8_t mn_b = 255, mn_g = 255, mn_r = 255;
    std::uint8_t mx_b = 0, mx_g = 0, mx_r = 0;
    std::uint32_t min_x = width, min_y = height, max_x = 0, max_y = 0;
    bool found_bbox = false;

    for (std::uint32_t gy = 0; gy < kSigGrid; ++gy) {
        const std::uint32_t y0 = sy[gy];
        const std::uint32_t y1 = sy[gy + 1u];
        const std::uint64_t rows = static_cast<std::uint64_t>(y1 - y0);
        std::uint64_t sb[kSigGrid]{};
        std::uint64_t sg[kSigGrid]{};
        std::uint64_t sr[kSigGrid]{};
        std::uint64_t sa[kSigGrid]{};
        for (std::uint32_t y = y0; y < y1; ++y) {
            const std::uint8_t* row = bgra + static_cast<size_t>(y) * width * 4u;
            bool row_bbox = false;
            for (std::uint32_t gx = 0; gx < kSigGrid; ++gx) {
                const std::uint32_t x0 = sx[gx];
                const std::uint32_t x1 = sx[gx + 1u];
                const std::uint32_t seg_len = x1 - x0;
                const std::uint8_t* p = row + static_cast<size_t>(x0) * 4u;
                std::uint32_t cb = 0, cg = 0, cr = 0, ca = 0;
                std::uint8_t s_min_a = 255, s_max_a = 0;
                std::uint8_t s_mn_b = 255, s_mn_g = 255, s_mn_r = 255;
                std::uint8_t s_mx_b = 0, s_mx_g = 0, s_mx_r = 0;
                for (std::uint32_t k = 0; k < seg_len; ++k) {
                    const std::uint8_t b = p[0], g = p[1], r = p[2], a = p[3];
                    p += 4;
                    cb += b; cg += g; cr += r; ca += a;
                    s_min_a = a < s_min_a ? a : s_min_a;
                    s_max_a = a > s_max_a ? a : s_max_a;
                    s_mn_b = b < s_mn_b ? b : s_mn_b;
                    s_mn_g = g < s_mn_g ? g : s_mn_g;
                    s_mn_r = r < s_mn_r ? r : s_mn_r;
                    s_mx_b = b > s_mx_b ? b : s_mx_b;
                    s_mx_g = g > s_mx_g ? g : s_mx_g;
                    s_mx_r = r > s_mx_r ? r : s_mx_r;
                }
                sb[gx] += cb; sg[gx] += cg; sr[gx] += cr; sa[gx] += ca;
                if (s_min_a > 16u) {
                    // Fast path: every pixel in this segment is opaque (a > 16).
                    visible += seg_len;
                    if (s_mn_b < mn_b) mn_b = s_mn_b;
                    if (s_mn_g < mn_g) mn_g = s_mn_g;
                    if (s_mn_r < mn_r) mn_r = s_mn_r;
                    if (s_mx_b > mx_b) mx_b = s_mx_b;
                    if (s_mx_g > mx_g) mx_g = s_mx_g;
                    if (s_mx_r > mx_r) mx_r = s_mx_r;
                    if (x0 < min_x) min_x = x0;
                    if (x1 - 1u > max_x) max_x = x1 - 1u;
                    row_bbox = true;
                } else if (s_max_a > 0u) {
                    // Exact per-pixel fallback only on semi-transparent / border segments.
                    const std::uint8_t* q = row + static_cast<size_t>(x0) * 4u;
                    for (std::uint32_t x = x0; x < x1; ++x, q += 4) {
                        const std::uint8_t a = q[3];
                        if (a > 0u) {
                            ++visible;
                            if (q[0] < mn_b) mn_b = q[0];
                            if (q[1] < mn_g) mn_g = q[1];
                            if (q[2] < mn_r) mn_r = q[2];
                            if (q[0] > mx_b) mx_b = q[0];
                            if (q[1] > mx_g) mx_g = q[1];
                            if (q[2] > mx_r) mx_r = q[2];
                            if (a > 16u) {
                                if (x < min_x) min_x = x;
                                if (x > max_x) max_x = x;
                                row_bbox = true;
                            }
                        }
                    }
                }
            }
            if (row_bbox) {
                if (!found_bbox) { min_y = y; found_bbox = true; }
                max_y = y;
            }
        }
        for (std::uint32_t gx = 0; gx < kSigGrid; ++gx) {
            const std::uint64_t count = rows * static_cast<std::uint64_t>(sx[gx + 1u] - sx[gx]);
            auto& cell = out_full_grid[gy * kSigGrid + gx];
            if (count) {
                cell.b = static_cast<std::uint32_t>(sb[gx] / count);
                cell.g = static_cast<std::uint32_t>(sg[gx] / count);
                cell.r = static_cast<std::uint32_t>(sr[gx] / count);
                cell.a = static_cast<std::uint32_t>(sa[gx] / count);
            } else {
                cell = {};
            }
        }
    }
    out_visible = visible;
    min_b = mn_b; min_g = mn_g; min_r = mn_r;
    max_b = mx_b; max_g = mx_g; max_r = mx_r;
    out_has_bbox = found_bbox;
    if (found_bbox) {
        out_bx0 = min_x; out_by0 = min_y;
        out_bw = max_x - min_x + 1u;
        out_bh = max_y - min_y + 1u;
    } else {
        out_bx0 = 0; out_by0 = 0; out_bw = 0; out_bh = 0;
    }
}
} // namespace detail

constexpr MediaKind classify_extension(std::wstring_view raw_ext) noexcept {
    if (!raw_ext.empty() && raw_ext.front() == L'.') raw_ext.remove_prefix(1);
    if (raw_ext.empty()) return MediaKind::Unsupported;
    constexpr std::wstring_view images[] = {
        L"jpg", L"jpeg", L"jpe", L"jfif", L"png", L"webp", L"bmp", L"gif", L"tif", L"tiff", L"heic", L"heif"
    };
    for (auto e : images) if (detail::equals_ascii_ci(raw_ext, e)) return MediaKind::Image;
    constexpr std::wstring_view videos[] = {
        L"mp4", L"mkv", L"mov", L"avi", L"webm", L"wmv", L"m4v"
    };
    for (auto e : videos) if (detail::equals_ascii_ci(raw_ext, e)) return MediaKind::Video;
    constexpr std::wstring_view docs[] = {
        L"pdf", L"docx", L"xlsx", L"pptx", L"doc", L"xls", L"ppt"
    };
    for (auto e : docs) if (detail::equals_ascii_ci(raw_ext, e)) return MediaKind::Document;
    return MediaKind::Unsupported;
}

enum class CloudThumbnailSource { Cloud, Local, Managed, InvalidOrFallback };

constexpr CloudThumbnailSource classify_cloud_source(std::wstring_view raw_header) noexcept {
    const auto v = detail::trim_ascii_ws(raw_header);
    if (detail::equals_ascii_ci(v, L"cloud")) return CloudThumbnailSource::Cloud;
    if (detail::equals_ascii_ci(v, L"local")) return CloudThumbnailSource::Local;
    if (detail::equals_ascii_ci(v, L"managed")) return CloudThumbnailSource::Managed;
    return CloudThumbnailSource::InvalidOrFallback;
}

constexpr bool accept_cloud_source(CloudThumbnailSource source, MediaKind kind) noexcept {
    if (kind == MediaKind::Unsupported) return false;
    return source == CloudThumbnailSource::Cloud ||
           source == CloudThumbnailSource::Local ||
           source == CloudThumbnailSource::Managed;
}

enum class BitmapAuthenticity {
    Authentic,
    InvalidDimensions,
    UnsupportedMedia,
    BlankOrTransparent,
    UniformColor,
    MatchesDefaultIcon
};

// Precomputed pure-data signature for a default OS extension icon so Explorer
// directories with hundreds of videos/documents never re-extract or re-hash
// reference icon grids on every GetThumbnail call.
struct DefaultIconSignature {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    bool has_full_grid = false;
    std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> full_grid{};
    bool has_bbox = false;
    std::uint32_t bbox_w = 0;
    std::uint32_t bbox_h = 0;
    std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> bbox_grid{};
};

inline bool compute_icon_signature(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                   DefaultIconSignature& out) noexcept {
    out = {};
    if (!bgra || !width || !height || width > 16384u || height > 16384u) return false;
    out.width = width;
    out.height = height;
    std::uint32_t bx0 = 0, by0 = 0, bw = 0, bh = 0;
    bool has_bbox = false;
    if (width >= detail::kSigGrid && height >= detail::kSigGrid) {
        std::uint64_t visible = 0;
        std::uint8_t min_b = 255, min_g = 255, min_r = 255;
        std::uint8_t max_b = 0, max_g = 0, max_r = 0;
        detail::single_pass_full_scan(bgra, width, height, visible,
                                      min_b, min_g, min_r, max_b, max_g, max_r,
                                      has_bbox, bx0, by0, bw, bh, out.full_grid);
        out.has_full_grid = true;
    } else {
        out.has_full_grid = detail::compute_signature_grid(bgra, width, height, 0, 0, width, height, out.full_grid);
        has_bbox = detail::visible_bbox(bgra, width, height, bx0, by0, bw, bh);
    }
    if (has_bbox) {
        out.bbox_w = bw;
        out.bbox_h = bh;
        if (bx0 == 0u && by0 == 0u && bw == width && bh == height && out.has_full_grid) {
            out.bbox_grid = out.full_grid;
            out.has_bbox = true;
        } else {
            out.has_bbox = detail::compute_signature_grid(bgra, width, height, bx0, by0, bw, bh, out.bbox_grid);
        }
    }
    return true;
}

// Single-pass candidate analysis state reused across all cached reference icons
// for the same thumbnail without re-scanning candidate pixels.
struct CandidateAnalysis {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    MediaKind kind = MediaKind::Unsupported;
    bool has_full_grid = false;
    std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> full_grid{};
    bool has_bbox = false;
    std::uint32_t bx0 = 0, by0 = 0, bw = 0, bh = 0;
    bool has_bbox_grid = false;
    std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> bbox_grid{};
};

inline BitmapAuthenticity analyze_bgra_candidate(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                                 MediaKind kind, CandidateAnalysis& out) noexcept {
    out = {};
    if (kind == MediaKind::Unsupported) return BitmapAuthenticity::UnsupportedMedia;
    if (!bgra || !width || !height || width > 16384u || height > 16384u) return BitmapAuthenticity::InvalidDimensions;
    out.width = width;
    out.height = height;
    out.kind = kind;

    const std::uint64_t total = static_cast<std::uint64_t>(width) * height;
    if (kind == MediaKind::Image) {
        // Images only reject completely transparent bitmaps; exit on first visible pixel.
        for (std::uint64_t i = 0; i < total; ++i) {
            if (bgra[static_cast<size_t>(i * 4u) + 3u] > 0u) return BitmapAuthenticity::Authentic;
        }
        return BitmapAuthenticity::BlankOrTransparent;
    }

    std::uint64_t visible = 0;
    std::uint8_t min_b = 255, min_g = 255, min_r = 255;
    std::uint8_t max_b = 0, max_g = 0, max_r = 0;
    if (width >= detail::kSigGrid && height >= detail::kSigGrid) {
        detail::single_pass_full_scan(bgra, width, height, visible,
                                      min_b, min_g, min_r, max_b, max_g, max_r,
                                      out.has_bbox, out.bx0, out.by0, out.bw, out.bh, out.full_grid);
        out.has_full_grid = true;
    } else {
        for (std::uint64_t i = 0; i < total; ++i) {
            const std::uint8_t* p = bgra + static_cast<size_t>(i * 4u);
            if (p[3] > 0u) {
                ++visible;
                if (p[0] < min_b) min_b = p[0];
                if (p[1] < min_g) min_g = p[1];
                if (p[2] < min_r) min_r = p[2];
                if (p[0] > max_b) max_b = p[0];
                if (p[1] > max_g) max_g = p[1];
                if (p[2] > max_r) max_r = p[2];
            }
        }
        if (visible > 0u) {
            out.has_full_grid = detail::compute_signature_grid(bgra, width, height, 0, 0, width, height, out.full_grid);
            out.has_bbox = detail::visible_bbox(bgra, width, height, out.bx0, out.by0, out.bw, out.bh);
        }
    }
    if (visible == 0u) return BitmapAuthenticity::BlankOrTransparent;
    const std::uint32_t spread = std::max({
        static_cast<std::uint32_t>(max_b - min_b),
        static_cast<std::uint32_t>(max_g - min_g),
        static_cast<std::uint32_t>(max_r - min_r)
    });
    if (spread <= 2u) return BitmapAuthenticity::UniformColor;
    if (out.has_bbox && out.has_full_grid &&
        out.bx0 == 0u && out.by0 == 0u && out.bw == width && out.bh == height) {
        out.bbox_grid = out.full_grid;
        out.has_bbox_grid = true;
    }
    return BitmapAuthenticity::Authentic;
}

inline BitmapAuthenticity assess_candidate_against_icon(const std::uint8_t* bgra, CandidateAnalysis& cand,
                                                        const DefaultIconSignature& icon,
                                                        const std::uint8_t* default_icon_bgra = nullptr) noexcept {
    if (!bgra || !cand.width || !cand.height || !icon.width || !icon.height ||
        (cand.kind != MediaKind::Video && cand.kind != MediaKind::Document)) {
        return BitmapAuthenticity::Authentic;
    }
    if (default_icon_bgra && cand.width == icon.width && cand.height == icon.height) {
        const std::uint64_t total = static_cast<std::uint64_t>(cand.width) * cand.height;
        // matched * 100 >= total * 95  <=>  mismatched <= (total * 5) / 100.
        const std::uint64_t max_mismatches = (total * 5u) / 100u;
        std::uint64_t mismatched = 0;
        for (std::uint64_t i = 0; i < total; ++i) {
            const std::uint8_t* a = bgra + static_cast<size_t>(i * 4u);
            const std::uint8_t* b = default_icon_bgra + static_cast<size_t>(i * 4u);
            const std::uint32_t d = detail::abs_diff(a[0], b[0]) + detail::abs_diff(a[1], b[1]) +
                                    detail::abs_diff(a[2], b[2]) + detail::abs_diff(a[3], b[3]);
            if (d > 24u && ++mismatched > max_mismatches) break;
        }
        if (mismatched <= max_mismatches) return BitmapAuthenticity::MatchesDefaultIcon;
    }
    if (cand.has_full_grid && icon.has_full_grid &&
        detail::grid_mad_x100(cand.full_grid, icon.full_grid) <= 800u) {
        return BitmapAuthenticity::MatchesDefaultIcon;
    }
    if (cand.has_bbox && icon.has_bbox) {
        // Catch centered/padded default icons whose opaque emblem matches the OS icon.
        const bool similar_aspect =
            (static_cast<std::uint64_t>(cand.bw) * icon.bbox_h * 10u <= static_cast<std::uint64_t>(icon.bbox_w) * cand.bh * 12u) &&
            (static_cast<std::uint64_t>(icon.bbox_w) * cand.bh * 10u <= static_cast<std::uint64_t>(cand.bw) * icon.bbox_h * 12u);
        if (similar_aspect) {
            if (!cand.has_bbox_grid) {
                cand.has_bbox_grid = detail::compute_signature_grid(
                    bgra, cand.width, cand.height, cand.bx0, cand.by0, cand.bw, cand.bh, cand.bbox_grid);
            }
            if (cand.has_bbox_grid && detail::grid_mad_x100(cand.bbox_grid, icon.bbox_grid) <= 1000u) {
                return BitmapAuthenticity::MatchesDefaultIcon;
            }
        }
    }
    return BitmapAuthenticity::Authentic;
}

// Reject blank, uniform-solid (for video/documents), or default-icon bitmaps
// so a ProgID/system icon never masquerades as a real video/document thumbnail.
inline BitmapAuthenticity assess_bgra_bitmap(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                             MediaKind kind,
                                             const std::uint8_t* default_icon_bgra = nullptr,
                                             std::uint32_t icon_width = 0, std::uint32_t icon_height = 0) noexcept {
    CandidateAnalysis cand{};
    const auto base = analyze_bgra_candidate(bgra, width, height, kind, cand);
    if (base != BitmapAuthenticity::Authentic) return base;
    if (default_icon_bgra && icon_width > 0 && icon_height > 0 && icon_width <= 16384u && icon_height <= 16384u &&
        (kind == MediaKind::Video || kind == MediaKind::Document)) {
        DefaultIconSignature icon_sig{};
        if (compute_icon_signature(default_icon_bgra, icon_width, icon_height, icon_sig)) {
            return assess_candidate_against_icon(bgra, cand, icon_sig, default_icon_bgra);
        }
    }
    return BitmapAuthenticity::Authentic;
}
}

