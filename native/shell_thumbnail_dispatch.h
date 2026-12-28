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
// A local-first attempt is allowed only while fresh metadata continues to
// describe a resident item. Once that observation is lost, do not resume the
// same local chain. Old delegation for other providers is unchanged.
class LocalAttemptFence {
    bool initially_resident_,blocked_=false;
public:
    explicit LocalAttemptFence(bool initially_resident):initially_resident_(initially_resident){}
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

// Reject blank, uniform-solid (for video/documents), or default-icon bitmaps
// so a ProgID/system icon never masquerades as a real video/document thumbnail.
inline BitmapAuthenticity assess_bgra_bitmap(const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
                                             MediaKind kind,
                                             const std::uint8_t* default_icon_bgra = nullptr,
                                             std::uint32_t icon_width = 0, std::uint32_t icon_height = 0) noexcept {
    if (kind == MediaKind::Unsupported) return BitmapAuthenticity::UnsupportedMedia;
    if (!bgra || !width || !height || width > 16384u || height > 16384u) return BitmapAuthenticity::InvalidDimensions;
    const std::uint64_t total = static_cast<std::uint64_t>(width) * height;
    std::uint64_t visible = 0;
    std::uint8_t min_b = 255, min_g = 255, min_r = 255;
    std::uint8_t max_b = 0, max_g = 0, max_r = 0;
    for (std::uint64_t i = 0; i < total; ++i) {
        const std::uint8_t* p = bgra + static_cast<size_t>(i * 4u);
        if (p[3] > 0) {
            ++visible;
            if (p[0] < min_b) min_b = p[0];
            if (p[1] < min_g) min_g = p[1];
            if (p[2] < min_r) min_r = p[2];
            if (p[0] > max_b) max_b = p[0];
            if (p[1] > max_g) max_g = p[1];
            if (p[2] > max_r) max_r = p[2];
        }
    }
    if (visible == 0) return BitmapAuthenticity::BlankOrTransparent;
    if (kind == MediaKind::Video || kind == MediaKind::Document) {
        const std::uint32_t spread = std::max({
            static_cast<std::uint32_t>(max_b - min_b),
            static_cast<std::uint32_t>(max_g - min_g),
            static_cast<std::uint32_t>(max_r - min_r)
        });
        if (spread <= 2u) return BitmapAuthenticity::UniformColor;
    }
    if (default_icon_bgra && icon_width > 0 && icon_height > 0 && icon_width <= 16384u && icon_height <= 16384u &&
        (kind == MediaKind::Video || kind == MediaKind::Document)) {
        if (width == icon_width && height == icon_height) {
            std::uint64_t matched = 0;
            for (std::uint64_t i = 0; i < total; ++i) {
                const std::uint8_t* a = bgra + static_cast<size_t>(i * 4u);
                const std::uint8_t* b = default_icon_bgra + static_cast<size_t>(i * 4u);
                const std::uint32_t d = detail::abs_diff(a[0], b[0]) + detail::abs_diff(a[1], b[1]) +
                                        detail::abs_diff(a[2], b[2]) + detail::abs_diff(a[3], b[3]);
                if (d <= 24u) ++matched;
            }
            if (matched * 100u >= total * 95u) return BitmapAuthenticity::MatchesDefaultIcon;
        }
        std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> cand_full{}, icon_full{};
        if (detail::compute_signature_grid(bgra, width, height, 0, 0, width, height, cand_full) &&
            detail::compute_signature_grid(default_icon_bgra, icon_width, icon_height, 0, 0, icon_width, icon_height, icon_full)) {
            if (detail::grid_mad_x100(cand_full, icon_full) <= 800u) return BitmapAuthenticity::MatchesDefaultIcon;
        }
        std::uint32_t cx0 = 0, cy0 = 0, cbw = 0, cbh = 0;
        std::uint32_t ix0 = 0, iy0 = 0, ibw = 0, ibh = 0;
        if (detail::visible_bbox(bgra, width, height, cx0, cy0, cbw, cbh) &&
            detail::visible_bbox(default_icon_bgra, icon_width, icon_height, ix0, iy0, ibw, ibh)) {
            // Catch centered/padded default icons whose opaque emblem matches the OS icon.
            const bool similar_aspect = (static_cast<std::uint64_t>(cbw) * ibh * 10u <= static_cast<std::uint64_t>(ibw) * cbh * 12u) &&
                                        (static_cast<std::uint64_t>(ibw) * cbh * 10u <= static_cast<std::uint64_t>(cbw) * ibh * 12u);
            std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> cand_box{}, icon_box{};
            if (similar_aspect &&
                detail::compute_signature_grid(bgra, width, height, cx0, cy0, cbw, cbh, cand_box) &&
                detail::compute_signature_grid(default_icon_bgra, icon_width, icon_height, ix0, iy0, ibw, ibh, icon_box)) {
                if (detail::grid_mad_x100(cand_box, icon_box) <= 1000u) return BitmapAuthenticity::MatchesDefaultIcon;
            }
        }
    }
    return BitmapAuthenticity::Authentic;
}
}

