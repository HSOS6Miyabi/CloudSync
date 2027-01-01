#if defined(_M_X64) && !defined(__AVX2__)
#error Build the x64 thumbnail test with /arch:AVX2
#endif
// Build at the deployment baseline, e.g. cl /std:c++20 /EHsc /arch:AVX2 /O2 /W4 /WX
#include "../native/shell_thumbnail_dispatch.h"
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <random>
#include <vector>

namespace {
using namespace cloudsync::shell_thumbnail_dispatch::detail;
using Byte = std::uint8_t;
using U32 = std::uint32_t;

void check(bool ok, const char* message) {
    if (!ok) {
        std::fprintf(stderr, "%s\n", message);
        std::exit(1);
    }
}

struct Scan {
    std::uint64_t visible{};
    Byte b{}, g{}, r{}, B{}, G{}, R{};
    bool found{};
    U32 x{}, y{}, w{}, h{};
    std::array<GridCell, kSigGrid * kSigGrid> grid{};
};

Scan scan(const Byte* data, U32 w, U32 h, bool dispatch) {
    Scan s;
    const auto run = dispatch ? single_pass_full_scan<kBgraAvx2> : single_pass_full_scan<false>;
    run(data, w, h, s.visible, s.b, s.g, s.r, s.B, s.G, s.R,
                          s.found, s.x, s.y, s.w, s.h, s.grid);
    return s;
}

void parity(const Byte* p, U32 w, U32 h) {
    const auto a = scan(p, w, h, false);
    const auto b = scan(p, w, h, true);
    check(a.visible == b.visible && a.b == b.b && a.g == b.g && a.r == b.r &&
          a.B == b.B && a.G == b.G && a.R == b.R && a.found == b.found &&
          a.x == b.x && a.y == b.y && a.w == b.w && a.h == b.h, "scan mismatch");
    for (std::size_t i = 0; i < a.grid.size(); ++i) {
        const auto& x = a.grid[i];
        const auto& y = b.grid[i];
        check(x.b == y.b && x.g == y.g && x.r == y.r && x.a == y.a, "grid mismatch");
    }
}

void test() {
    const bool simd = kBgraAvx2;
    std::mt19937 rng(20270101);
    for (U32 offset = 0; offset < 32; ++offset) {
      BgraPixels frame(offset + 319 * 17 * 4);
      check((reinterpret_cast<std::uintptr_t>(frame.data()) & 31u) == 0, "unaligned allocation");
      for (auto& v : frame) v = static_cast<Byte>(rng());
      parity(frame.data() + offset, 319, 17);
      for (U32 n = 0; n <= 1025; ++n) {
        BgraPixels buf(32 + offset + 4 * n);
        auto* p = buf.data() + 32 + offset;
        const auto span = bgra_span(p, n);
        if (span.end) {
            check(span.begin < 8 && span.end <= n && n - span.end < 8 &&
                  span.begin < span.end && (span.end - span.begin) % 8 == 0 &&
                  (offset + span.begin * 4) % 32 == 0, "invalid aligned interval");
        } else {
            check(offset % 4 != 0 || n < 8 + ((32 - offset) % 32) / 4, "missed aligned interval");
        }
        for (auto& v : buf) v = static_cast<Byte>(rng());
        const auto a = bgra_segment(p, n, false);
        const auto b = bgra_segment(p, n, simd);
        for (unsigned c = 0; c < 4; ++c)
            check(a.sums[c] == b.sums[c] && a.low[c] == b.low[c] &&
                  a.high[c] == b.high[c], "segment mismatch");
        for (U32 i = 0; i < n; ++i) p[i*4+3] = 255;
        check(bgra_opaque(p, n), "opaque mismatch");
        if (n) {
            p[3] = 0;
            check(!bgra_opaque(p, n), "first pixel missed");
            p[3] = 255;
            p[n*4-1] = 254;
            check(!bgra_opaque(p, n), "last pixel missed");
            p[n*4-1] = 255;
            p[(n/2)*4+3] = 127;
            check(!bgra_opaque(p, n), "middle pixel missed");
        }
      }
    }
    // The only bbox pixel moves across every lane and the scalar tail.
    // Fully transparent white must never affect the visible RGB extrema.
    for (U32 x : {0u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 15u, 16u, 271u}) {
        BgraPixels data(272*16*4, 255);
        for (U32 i = 3; i < data.size(); i += 4) data[i] = 0;
        const auto at = (272*5 + x)*4;
        std::fill_n(data.data() + at, 4, Byte{17});
        std::fill_n(data.data() + 272*4, 4, Byte{16});
        parity(data.data(), 272, 16);
        auto s = scan(data.data(), 272, 16, true);
        check(s.visible == 2 && s.b == 16 && s.B == 17 && s.found &&
              s.x == x && s.y == 5 && s.w == 1 && s.h == 1, "mixed mask bounds mismatch");
    }
    for (U32 w : {16u, 255u, 256u, 257u, 319u, 511u, 1024u, 16383u, 16384u}) {
        constexpr U32 h = 33;
        BgraPixels data(w*h*4, 255);
        auto* p = data.data();
        parity(p, w, h);
        for (auto& v : data) v = static_cast<Byte>(rng());
        for (U32 alpha : {0u, 1u, 16u, 17u, 255u, 256u}) {
            constexpr Byte edges[] = {0, 1, 16, 17, 255};
            for (U32 i = 0; i < w*h; ++i)
                p[i*4+3] = alpha == 256 ? edges[i%5] : static_cast<Byte>(alpha);
            parity(p, w, h);
        }
    }
}

// Same scan and input in both cases. Alternate order and report medians.
void bench(U32 w, bool mixed, U32 offset = 0) {
    BgraPixels storage(w*w*4 + offset, 255);
    auto* data = storage.data() + offset;
    std::mt19937 rng(42);
    for (U32 i = 0; i < w*w*4; ++i) {
        if (i%4 != 3) data[i] = static_cast<Byte>(rng());
        else if (mixed) data[i] = static_cast<Byte>(rng() % 33);
    }
    parity(data, w, w);
    const U32 rounds = 8388608u / (w*w);
    volatile std::uint64_t sink = 0;
    auto time_scan = [&](bool dispatch) {
        const auto start = std::chrono::steady_clock::now();
        for (U32 i = 0; i < rounds; ++i) {
            data[0] = static_cast<Byte>(i);
            auto s = scan(data, w, w, dispatch);
            sink = sink + s.visible + s.grid[i % s.grid.size()].b + s.R;
        }
        return std::chrono::duration<double, std::micro>(
            std::chrono::steady_clock::now() - start).count() / rounds;
    };
    std::array<double, 5> scalar{}, automatic{};
    for (std::size_t i = 0; i < scalar.size(); ++i) {
        if (i%2) automatic[i] = time_scan(true);
        scalar[i] = time_scan(false);
        if (!(i%2)) automatic[i] = time_scan(true);
    }
    std::sort(scalar.begin(), scalar.end());
    std::sort(automatic.begin(), automatic.end());
    std::printf("%s %ux%u offset=%u scalar_us=%.2f production_us=%.2f ratio=%.2f MiB/s=%.1f\n",
                mixed ? "mixed" : "opaque", w, w, offset, scalar[2], automatic[2],
                scalar[2] / automatic[2], w * w * 4.0 * 1e6 / (1048576 * automatic[2]));
}
} // namespace

int main() {
    test();
    std::printf("native thumbnail parity PASS offsets=0..31 lengths=0..1025 compiled_avx2=%d\n",
                cloudsync::shell_thumbnail_dispatch::detail::kBgraAvx2 ? 1 : 0);
    for (U32 w : {256u, 1024u}) {
        bench(w, false);
        bench(w, true);
    }
    bench(1024, true, 4);
    bench(1024, true, 1);
}
