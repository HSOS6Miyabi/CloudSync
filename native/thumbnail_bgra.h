#pragma once
#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <new>
#include <cstring>
#include <vector>

// The installer enforces the x64 AVX2 baseline before loading Explorer extensions.
#if (defined(_M_X64) || defined(__x86_64__)) && !defined(_M_ARM64EC)
#include <immintrin.h>
#if defined(__GNUC__) || defined(__clang__)
#define CLOUDSYNC_BGRA_AVX2 __attribute__((target("avx2")))
#else
#define CLOUDSYNC_BGRA_AVX2
#endif
#endif

namespace cloudsync::shell_thumbnail_dispatch::detail {
// GDI owns DIB memory. Only our GetDIBits and icon cache vectors use this allocator.
template<class T> struct BgraAllocator {
    using value_type = T;
    BgraAllocator() = default;
    template<class U> BgraAllocator(const BgraAllocator<U>&) noexcept {}
    T* allocate(std::size_t n) {
        if (n > ~std::size_t{0} / sizeof(T)) throw std::bad_array_new_length();
        return static_cast<T*>(::operator new(n * sizeof(T), std::align_val_t{32}));
    }
    void deallocate(T* p, std::size_t) noexcept { ::operator delete(p, std::align_val_t{32}); }
    bool operator==(const BgraAllocator&) const noexcept = default;
};
using BgraPixels = std::vector<std::uint8_t, BgraAllocator<std::uint8_t>>;

// p + 4*k can be a multiple of 32 iff p is a multiple of gcd(4,32)=4.
// Return an empty span if no complete aligned group fits. Never split a pixel,
// read into the next grid cell or copy a short segment for alignment.
struct BgraSpan { std::uint32_t begin, end; };
inline BgraSpan bgra_span(const std::uint8_t* p, std::uint32_t count) noexcept {
    const auto offset = static_cast<unsigned>(reinterpret_cast<std::uintptr_t>(p) & 31u);
    const auto first = ((32u - offset) & 31u) / 4u;
    if ((offset & 3u) || count < first + 8u) return {};
    return {first, first + ((count - first) & ~7u)};
}

struct alignas(32) BgraSegment {
    std::uint32_t sums[4]{};
    std::uint8_t low[4]{255,255,255,255}, high[4]{};
    std::uint8_t padding[8]{}; // Keep one aligned result per 32-byte slot.
};

#ifdef CLOUDSYNC_BGRA_AVX2
CLOUDSYNC_BGRA_AVX2 inline void bgra_extrema(__m256i lo, __m256i hi, BgraSegment& out) noexcept {
    auto l = _mm_min_epu8(_mm256_castsi256_si128(lo), _mm256_extracti128_si256(lo, 1));
    auto h = _mm_max_epu8(_mm256_castsi256_si128(hi), _mm256_extracti128_si256(hi, 1));
    l = _mm_min_epu8(l, _mm_srli_si128(l, 8));
    h = _mm_max_epu8(h, _mm_srli_si128(h, 8));
    const auto minimum = _mm_cvtsi128_si32(_mm_min_epu8(l, _mm_srli_si128(l, 4)));
    const auto maximum = _mm_cvtsi128_si32(_mm_max_epu8(h, _mm_srli_si128(h, 4)));
    std::memcpy(out.low, &minimum, sizeof minimum);
    std::memcpy(out.high, &maximum, sizeof maximum);
}

inline constexpr bool kBgraAvx2 = true;
#else
inline constexpr bool kBgraAvx2 = false;
#endif

#ifdef CLOUDSYNC_BGRA_AVX2
// Width is capped at 16384, divided into 16 columns. Each 16-bit lane
// accumulates at most 1024/4 bytes (65280). Widen before the final reduction.
CLOUDSYNC_BGRA_AVX2 inline void bgra_blocks(const std::uint8_t* p, std::uint32_t count,
                                           BgraSegment& out) noexcept {
    const auto zero = _mm256_setzero_si256();
    auto sums = zero, lo = _mm256_set1_epi8(-1), hi = zero;
    for (std::uint32_t i = 0; i < count; i += 8, p += 32) {
        const auto v = _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
        lo = _mm256_min_epu8(lo, v);
        hi = _mm256_max_epu8(hi, v);
        sums = _mm256_add_epi16(sums, _mm256_add_epi16(
            _mm256_unpacklo_epi8(v, zero), _mm256_unpackhi_epi8(v, zero)));
    }
    auto totals = _mm256_add_epi32(_mm256_unpacklo_epi16(sums, zero), _mm256_unpackhi_epi16(sums, zero));
    _mm_store_si128(reinterpret_cast<__m128i*>(out.sums),
        _mm_add_epi32(_mm256_castsi256_si128(totals), _mm256_extracti128_si256(totals, 1)));
    bgra_extrema(lo, hi, out);
}

CLOUDSYNC_BGRA_AVX2 inline void bgra_mixed_blocks(const std::uint8_t* p, std::uint32_t x,
        std::uint32_t end, BgraSegment& out, std::uint64_t& visible,
        std::uint32_t& min_x, std::uint32_t& max_x, bool& row_bbox) noexcept {
    const auto zero = _mm256_setzero_si256();
    auto lo = _mm256_set1_epi8(-1), hi = zero;
    for (; x < end; x += 8, p += 32) {
        const auto v = _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
        const auto alpha = _mm256_srli_epi32(v, 24);
        const auto active = _mm256_cmpgt_epi32(alpha, zero);
        const unsigned mask = _mm256_movemask_ps(_mm256_castsi256_ps(active));
        if (!mask) continue;
        visible += static_cast<unsigned>(std::popcount(mask));
        // Transparent RGB can contain arbitrary bytes. Use neutral extrema.
        lo = _mm256_min_epu8(lo, _mm256_blendv_epi8(_mm256_set1_epi8(-1), v, active));
        hi = _mm256_max_epu8(hi, _mm256_and_si256(v, active));
        const auto solid = _mm256_cmpgt_epi32(alpha, _mm256_set1_epi32(16));
        const unsigned box = _mm256_movemask_ps(_mm256_castsi256_ps(solid));
        if (box) {
            min_x = std::min(min_x, x + static_cast<unsigned>(std::countr_zero(box)));
            max_x = std::max(max_x, x + 31u - static_cast<unsigned>(std::countl_zero(box)));
            row_bbox = true;
        }
    }
    bgra_extrema(lo, hi, out);
}

CLOUDSYNC_BGRA_AVX2 inline bool bgra_opaque_blocks(const std::uint8_t* p, std::size_t count) noexcept {
    const auto alpha = _mm256_set1_epi32(-16777216);
    for (std::size_t i = 0; i < count; i += 8, p += 32) {
        const auto v = _mm256_load_si256(reinterpret_cast<const __m256i*>(p));
        if (!_mm256_testc_si256(v, alpha)) {
            return false;
        }
    }
    return true;
}
#endif

inline void bgra_scalar(const std::uint8_t* p, std::uint32_t count, BgraSegment& out) noexcept {
    for (; count; --count, p += 4) {
        for (unsigned c = 0; c < 4; ++c) {
            out.sums[c] += p[c];
            out.low[c] = std::min(out.low[c], p[c]);
            out.high[c] = std::max(out.high[c], p[c]);
        }
    }
}

inline BgraSegment bgra_segment(const std::uint8_t* p, std::uint32_t count, bool use_avx2) noexcept {
    BgraSegment out;
#ifdef CLOUDSYNC_BGRA_AVX2
    if (use_avx2 && count <= 1024) {
        const auto span = bgra_span(p, count);
        if (span.end) {
            bgra_blocks(p + span.begin * 4, span.end - span.begin, out);
            bgra_scalar(p, span.begin, out);
            p += span.end * 4;
            count -= span.end;
        }
    }
#else
    (void)use_avx2;
#endif
    bgra_scalar(p, count, out);
    return out;
}

inline bool bgra_opaque(const std::uint8_t* p, std::size_t count) noexcept {
#ifdef CLOUDSYNC_BGRA_AVX2
    if (count >= 8 && !(reinterpret_cast<std::uintptr_t>(p) & 3u)) {
        // At most seven complete pixels precede the next 32-byte boundary.
        while (reinterpret_cast<std::uintptr_t>(p) & 31u) {
            if (p[3] != 255) return false;
            p += 4;
            --count;
        }
        const auto n = count & ~std::size_t{7};
        if (!bgra_opaque_blocks(p, n)) return false;
        p += n * 4;
        count -= n;
    }
#endif
    for (; count; --count, p += 4) if (p[3] != 255) return false;
    return true;
}
} // namespace cloudsync::shell_thumbnail_dispatch::detail

#undef CLOUDSYNC_BGRA_AVX2
