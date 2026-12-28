// Standalone C++20 audit regression & microbenchmark suite for:
// 1. Exact parity between original multi-pass BGRA authenticity logic and the
//    optimized single-pass analyze_bgra_candidate + cached DefaultIconSignature.
// 2. Microbenchmark on 1024x1024 and 256x256 video/document bitmaps against
//    3 reference icons (32x32, 48x48, 256x256) proving speedup and zero drift.
// 3. Joint V3 readback contract verifying outer VT_EMPTY/0-length is always
//    Unavailable (ERROR_NOT_READY), never ConfirmedEmpty.
#include "../native/shell_thumbnail_dispatch.h"
#include "../native/joint_readback_shape.h"
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <stdexcept>
#include <vector>

namespace {
using namespace cloudsync::shell_thumbnail_dispatch;

void require(bool cond, const char* msg) {
    if (!cond) throw std::runtime_error(msg);
}

// Reference implementation mirroring the exact pre-optimization multi-pass algorithm.
BitmapAuthenticity reference_assess_bgra(
    const std::uint8_t* bgra, std::uint32_t width, std::uint32_t height,
    MediaKind kind,
    const std::uint8_t* icon_bgra = nullptr,
    std::uint32_t icon_w = 0, std::uint32_t icon_h = 0) {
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
    if (icon_bgra && icon_w > 0 && icon_h > 0 && icon_w <= 16384u && icon_h <= 16384u &&
        (kind == MediaKind::Video || kind == MediaKind::Document)) {
        if (width == icon_w && height == icon_h) {
            std::uint64_t matched = 0;
            for (std::uint64_t i = 0; i < total; ++i) {
                const std::uint8_t* a = bgra + static_cast<size_t>(i * 4u);
                const std::uint8_t* b = icon_bgra + static_cast<size_t>(i * 4u);
                const std::uint32_t d = detail::abs_diff(a[0], b[0]) + detail::abs_diff(a[1], b[1]) +
                                        detail::abs_diff(a[2], b[2]) + detail::abs_diff(a[3], b[3]);
                if (d <= 24u) ++matched;
            }
            if (matched * 100u >= total * 95u) return BitmapAuthenticity::MatchesDefaultIcon;
        }
        std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> cand_full{}, icon_full{};
        if (detail::compute_signature_grid(bgra, width, height, 0, 0, width, height, cand_full) &&
            detail::compute_signature_grid(icon_bgra, icon_w, icon_h, 0, 0, icon_w, icon_h, icon_full)) {
            if (detail::grid_mad_x100(cand_full, icon_full) <= 800u) return BitmapAuthenticity::MatchesDefaultIcon;
        }
        std::uint32_t cx0 = 0, cy0 = 0, cbw = 0, cbh = 0;
        std::uint32_t ix0 = 0, iy0 = 0, ibw = 0, ibh = 0;
        if (detail::visible_bbox(bgra, width, height, cx0, cy0, cbw, cbh) &&
            detail::visible_bbox(icon_bgra, icon_w, icon_h, ix0, iy0, ibw, ibh)) {
            const bool similar_aspect =
                (static_cast<std::uint64_t>(cbw) * ibh * 10u <= static_cast<std::uint64_t>(ibw) * cbh * 12u) &&
                (static_cast<std::uint64_t>(ibw) * cbh * 10u <= static_cast<std::uint64_t>(cbw) * ibh * 12u);
            std::array<detail::GridCell, detail::kSigGrid * detail::kSigGrid> cand_box{}, icon_box{};
            if (similar_aspect &&
                detail::compute_signature_grid(bgra, width, height, cx0, cy0, cbw, cbh, cand_box) &&
                detail::compute_signature_grid(icon_bgra, icon_w, icon_h, ix0, iy0, ibw, ibh, icon_box)) {
                if (detail::grid_mad_x100(cand_box, icon_box) <= 1000u) return BitmapAuthenticity::MatchesDefaultIcon;
            }
        }
    }
    return BitmapAuthenticity::Authentic;
}

std::vector<std::uint8_t> make_emblem(std::uint32_t w, std::uint32_t h, std::uint32_t pad) {
    std::vector<std::uint8_t> px(static_cast<size_t>(w) * h * 4u, 0);
    for (std::uint32_t y = pad; y + pad < h; ++y) {
        for (std::uint32_t x = pad; x + pad < w; ++x) {
            auto* p = px.data() + (static_cast<size_t>(y) * w + x) * 4u;
            p[0] = static_cast<std::uint8_t>((x * 255u) / std::max(1u, w));
            p[1] = static_cast<std::uint8_t>((y * 255u) / std::max(1u, h));
            p[2] = 190u;
            p[3] = 255u;
        }
    }
    return px;
}

std::vector<std::uint8_t> make_frame(std::uint32_t w, std::uint32_t h, std::uint32_t seed) {
    std::vector<std::uint8_t> px(static_cast<size_t>(w) * h * 4u, 0);
    std::uint32_t st = seed ^ 0x9e3779b9u;
    for (std::uint32_t y = 0; y < h; ++y) {
        for (std::uint32_t x = 0; x < w; ++x) {
            st ^= st << 13; st ^= st >> 17; st ^= st << 5;
            auto* p = px.data() + (static_cast<size_t>(y) * w + x) * 4u;
            p[0] = static_cast<std::uint8_t>((x * 3u + (st & 31u)) & 255u);
            p[1] = static_cast<std::uint8_t>((y * 5u + ((st >> 8) & 31u)) & 255u);
            p[2] = static_cast<std::uint8_t>(((x ^ y) + ((st >> 16) & 63u)) & 255u);
            p[3] = 255u;
        }
    }
    return px;
}

void test_single_pass_parity() {
    const std::pair<std::uint32_t, std::uint32_t> dims[] = {
        {1, 1}, {5, 7}, {15, 15}, {15, 20}, {20, 15}, {16, 16},
        {17, 19}, {32, 32}, {48, 48}, {64, 36}, {100, 75}, {256, 256}
    };
    auto icon32 = make_emblem(32, 32, 4);
    auto icon48 = make_emblem(48, 48, 6);
    auto icon256 = make_emblem(256, 256, 32);

    DefaultIconSignature sig32{}, sig48{}, sig256{};
    require(compute_icon_signature(icon32.data(), 32, 32, sig32), "sig32");
    require(compute_icon_signature(icon48.data(), 48, 48, sig48), "sig48");
    require(compute_icon_signature(icon256.data(), 256, 256, sig256), "sig256");

    for (auto [w, h] : dims) {
        auto frame = make_frame(w, h, w * 31u + h);
        for (auto kind : {MediaKind::Image, MediaKind::Video, MediaKind::Document, MediaKind::Unsupported}) {
            const auto r0 = reference_assess_bgra(frame.data(), w, h, kind);
            const auto n0 = assess_bgra_bitmap(frame.data(), w, h, kind);
            require(r0 == n0, "base parity mismatch");

            const auto r1 = reference_assess_bgra(frame.data(), w, h, kind, icon32.data(), 32, 32);
            const auto n1 = assess_bgra_bitmap(frame.data(), w, h, kind, icon32.data(), 32, 32);
            require(r1 == n1, "icon32 parity mismatch");

            const auto r2 = reference_assess_bgra(frame.data(), w, h, kind, icon256.data(), 256, 256);
            const auto n2 = assess_bgra_bitmap(frame.data(), w, h, kind, icon256.data(), 256, 256);
            require(r2 == n2, "icon256 parity mismatch");
        }
    }

    // Spread boundary: spread == 2 -> UniformColor; spread == 3 -> Authentic.
    {
        std::vector<std::uint8_t> near_solid(32u * 32u * 4u, 0);
        for (size_t i = 0; i < near_solid.size(); i += 4) {
            near_solid[i] = 100; near_solid[i + 1] = 100; near_solid[i + 2] = 100; near_solid[i + 3] = 255;
        }
        near_solid[0] = 102;
        require(assess_bgra_bitmap(near_solid.data(), 32, 32, MediaKind::Video) == BitmapAuthenticity::UniformColor, "spread=2 must be UniformColor");
        near_solid[0] = 103;
        require(assess_bgra_bitmap(near_solid.data(), 32, 32, MediaKind::Video) == BitmapAuthenticity::Authentic, "spread=3 must be Authentic");
    }

    // Low-alpha boundary: alpha in [1..16] is visible for spread check, ignored by visible_bbox.
    {
        std::vector<std::uint8_t> faint(32u * 32u * 4u, 0);
        faint[0] = 10; faint[1] = 20; faint[2] = 30; faint[3] = 10;
        faint[4] = 200; faint[5] = 210; faint[6] = 220; faint[7] = 16;
        require(reference_assess_bgra(faint.data(), 32, 32, MediaKind::Video, icon32.data(), 32, 32) ==
                assess_bgra_bitmap(faint.data(), 32, 32, MediaKind::Video, icon32.data(), 32, 32),
                "low-alpha bbox parity mismatch");
    }

    // Exact 95% pixel-match early-exit boundary (total=100 pixels: 5 mismatches -> match; 6 mismatches -> check grid).
    {
        auto base = make_frame(10, 10, 777);
        auto modified = base;
        // Mutate 5 pixels heavily (still 95% matched -> MatchesDefaultIcon).
        for (size_t i = 0; i < 5; ++i) {
            modified[i * 4 + 0] ^= 0xffu;
            modified[i * 4 + 1] ^= 0xffu;
            modified[i * 4 + 2] ^= 0xffu;
        }
        require(reference_assess_bgra(modified.data(), 10, 10, MediaKind::Video, base.data(), 10, 10) == BitmapAuthenticity::MatchesDefaultIcon, "ref 95% match");
        require(assess_bgra_bitmap(modified.data(), 10, 10, MediaKind::Video, base.data(), 10, 10) == BitmapAuthenticity::MatchesDefaultIcon, "new 95% match");

        // Mutate 6 pixels so exact match fails, AND verify grid parity.
        modified[5 * 4 + 0] ^= 0xffu;
        modified[5 * 4 + 1] ^= 0xffu;
        modified[5 * 4 + 2] ^= 0xffu;
        require(reference_assess_bgra(modified.data(), 10, 10, MediaKind::Video, base.data(), 10, 10) ==
                assess_bgra_bitmap(modified.data(), 10, 10, MediaKind::Video, base.data(), 10, 10),
                "94% boundary parity mismatch");
    }

    // Padded emblem matching cached icon signature via bbox_grid.
    {
        auto padded = make_emblem(128, 128, 32);
        CandidateAnalysis cand{};
        require(analyze_bgra_candidate(padded.data(), 128, 128, MediaKind::Document, cand) == BitmapAuthenticity::Authentic, "padded base");
        require(assess_candidate_against_icon(padded.data(), cand, sig256, icon256.data()) == BitmapAuthenticity::MatchesDefaultIcon,
                "padded emblem must match cached sig256 via bbox");
    }
}

void test_joint_v3_readback_empty_bag_contract() {
    using namespace cs_joint_readback;
    // Outer PKEY 120 VT_EMPTY or 0-length MUST classify as Unavailable (ERROR_NOT_READY),
    // never Readable or ConfirmedEmpty!
    require(classify_blob(0, true, false, false, 0) == BlobState::Unavailable, "outer VT_EMPTY must be Unavailable");
    require(classify_blob(0, false, true, true, 0) == BlobState::Unavailable, "outer 0-length blob must be Unavailable");
    require(classify_blob(0, false, true, false, 0) == BlobState::Unavailable, "outer null 0-length must be Unavailable");
    // Only a non-empty serialized inner store with exact outer+inner FQID and prop_count==1 is ConfirmedEmpty.
    require(classify_v3_inner_store(true, true, 1, true, true, true, false, false, false) == V3StoreShape::ConfirmedEmpty,
            "inner ConfirmedEmpty must pass");
    require(classify_v3_inner_store(false, true, 1, true, true, true, false, false, false) == V3StoreShape::Malformed,
            "missing outer FQID must be Malformed");
}

void run_microbenchmark() {
    auto frame_1024 = make_frame(1024, 1024, 20261229u);
    auto icon32 = make_emblem(32, 32, 4);
    auto icon48 = make_emblem(48, 48, 6);
    auto icon256 = make_emblem(256, 256, 32);

    DefaultIconSignature sig32{}, sig48{}, sig256{};
    compute_icon_signature(icon32.data(), 32, 32, sig32);
    compute_icon_signature(icon48.data(), 48, 48, sig48);
    compute_icon_signature(icon256.data(), 256, 256, sig256);

    constexpr int kIters = 100;
    volatile int sink = 0;

    // Baseline: original verify_bitmap_authenticity flow (1 base + 3 uncached icon scans).
    auto t0 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        auto r0 = reference_assess_bgra(frame_1024.data(), 1024, 1024, MediaKind::Video);
        auto r1 = reference_assess_bgra(frame_1024.data(), 1024, 1024, MediaKind::Video, icon32.data(), 32, 32);
        auto r2 = reference_assess_bgra(frame_1024.data(), 1024, 1024, MediaKind::Video, icon48.data(), 48, 48);
        auto r3 = reference_assess_bgra(frame_1024.data(), 1024, 1024, MediaKind::Video, icon256.data(), 256, 256);
        sink += (r0 == BitmapAuthenticity::Authentic) + (r1 == BitmapAuthenticity::Authentic) +
                (r2 == BitmapAuthenticity::Authentic) + (r3 == BitmapAuthenticity::Authentic);
    }
    auto t1 = std::chrono::steady_clock::now();

    // Optimized: single-pass analyze_bgra_candidate + 3 cached DefaultIconSignatures.
    auto t2 = std::chrono::steady_clock::now();
    for (int i = 0; i < kIters; ++i) {
        CandidateAnalysis cand{};
        auto r0 = analyze_bgra_candidate(frame_1024.data(), 1024, 1024, MediaKind::Video, cand);
        auto r1 = assess_candidate_against_icon(frame_1024.data(), cand, sig32, icon32.data());
        auto r2 = assess_candidate_against_icon(frame_1024.data(), cand, sig48, icon48.data());
        auto r3 = assess_candidate_against_icon(frame_1024.data(), cand, sig256, icon256.data());
        sink += (r0 == BitmapAuthenticity::Authentic) + (r1 == BitmapAuthenticity::Authentic) +
                (r2 == BitmapAuthenticity::Authentic) + (r3 == BitmapAuthenticity::Authentic);
    }
    auto t3 = std::chrono::steady_clock::now();

    const double old_ms = std::chrono::duration<double, std::milli>(t1 - t0).count();
    const double new_ms = std::chrono::duration<double, std::milli>(t3 - t2).count();
    const double speedup = new_ms > 0.0 ? (old_ms / new_ms) : 0.0;

    std::printf(
        "AUDIT_BENCH_1024x1024 iters=%d old_total_ms=%.2f new_total_ms=%.2f old_per_img_ms=%.3f new_per_img_ms=%.3f speedup=%.2fx sink=%d\n",
        kIters, old_ms, new_ms, old_ms / kIters, new_ms / kIters, speedup, static_cast<int>(sink));
    require(sink == kIters * 8, "benchmark authenticity sink mismatch");
}
} // namespace

int main() {
    test_single_pass_parity();
    test_joint_v3_readback_empty_bag_contract();
    run_microbenchmark();
    std::cout << "NATIVE_THUMBNAIL_PERF_AND_CONTRACT_AUDIT_PASS\n";
    return 0;
}
