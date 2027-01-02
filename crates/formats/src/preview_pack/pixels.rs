//! Integer moments of visible preview pixels. Keep floating-point evaluation
//! in the caller so that the public metrics have the same rounding as before.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Stats {
    pub(crate) visible: u64,
    pub(crate) min_luma: u8,
    pub(crate) max_luma: u8,
    pub(crate) sum: u64,
    pub(crate) sum_sq: u64,
}

fn scalar<const N: usize>(bytes: &[u8]) -> Stats {
    let mut s = Stats {
        visible: 0,
        min_luma: 255,
        max_luma: 0,
        sum: 0,
        sum_sq: 0,
    };
    for p in bytes.chunks_exact(N) {
        if (N == 2 || N == 4) && p[N - 1] == 0 {
            continue;
        }
        let y = if N <= 2 {
            p[0]
        } else {
            ((u32::from(p[0]) * 299 + u32::from(p[1]) * 587 + u32::from(p[2]) * 114) / 1000) as u8
        };
        s.visible += 1;
        s.min_luma = s.min_luma.min(y);
        s.max_luma = s.max_luma.max(y);
        s.sum += u64::from(y);
        s.sum_sq += u64::from(y) * u64::from(y);
    }
    s
}

/// N is the byte width of L, LA, RGB or RGBA, respectively.
pub(crate) fn measure<const N: usize>(bytes: &[u8]) -> Stats {
    assert!((1..=4).contains(&N));
    #[cfg(all(
        target_feature = "avx2",
        any(target_arch = "x86", target_arch = "x86_64")
    ))]
    if bytes.len() >= 64 * N {
        // SAFETY: only compiled when AVX2 is a target requirement.
        return unsafe { simd::measure::<N>(bytes) };
    }
    scalar::<N>(bytes)
}

#[cfg(all(
    target_feature = "avx2",
    any(target_arch = "x86", target_arch = "x86_64")
))]
mod simd {
    use super::{scalar, Stats};
    #[cfg(target_arch = "x86")]
    use std::arch::x86::*;
    #[cfg(target_arch = "x86_64")]
    use std::arch::x86_64::*;

    fn lanes(v: __m256i) -> [u32; 8] {
        // SAFETY: both types occupy 32 bytes with all bit patterns valid.
        unsafe { std::mem::transmute(v) }
    }

    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn measure<const N: usize>(bytes: &[u8]) -> Stats {
        assert!((1..=4).contains(&N));
        // SAFETY: all bit patterns are valid in __m256i. align_to supplies
        // only complete, 32-byte-aligned vectors inside the original slice.
        let (prefix, words, _) = unsafe { bytes.align_to::<__m256i>() };
        // For RGB, 32 == -1 (mod 3). Skip at most two more vectors until
        // both the address and pixel boundary agree, then take 96-byte groups.
        let skip = if N == 3 { prefix.len() % 3 } else { 0 };
        let base = prefix.len() + skip * 32;
        let shift = (N - base % N) % N;
        let start = base + shift;
        // An odd LA address (or non-word-aligned RGBA) cannot be fixed by
        // skipping whole pixels. Reserve one aligned word for lookahead and
        // realign in registers. The scalar ends own all other whole pixels.
        let extra = usize::from(shift != 0);
        let groups = words.len().saturating_sub(skip + extra) / N;
        if groups == 0 {
            return scalar::<N>(bytes);
        }
        let end = start + groups * 32 * N;
        let mut stats = scalar::<N>(&bytes[..start]);
        let tail = scalar::<N>(&bytes[end..]);
        stats.visible += tail.visible;
        stats.sum += tail.sum;
        stats.sum_sq += tail.sum_sq;
        stats.min_luma = stats.min_luma.min(tail.min_luma);
        stats.max_luma = stats.max_luma.max(tail.max_luma);
        let aligned = &words[skip..skip + groups * N + extra];
        match shift {
            0 => accumulate::<N, 0>(aligned, &mut stats),
            1 => accumulate::<N, 1>(aligned, &mut stats),
            2 => accumulate::<N, 2>(aligned, &mut stats),
            3 => accumulate::<N, 3>(aligned, &mut stats),
            _ => unreachable!(),
        }
        stats
    }

    #[target_feature(enable = "avx2")]
    fn expand_rgb(words: &[__m256i]) -> [__m256i; 4] {
        // Pair the two 48-byte halves, so each lane shuffles 16 RGB pixels.
        let a = _mm256_permute2x128_si256::<0x30>(words[0], words[1]);
        let b = _mm256_permute2x128_si256::<0x21>(words[0], words[2]);
        let c = _mm256_permute2x128_si256::<0x30>(words[1], words[2]);
        let mask = _mm256_broadcastsi128_si256(_mm_setr_epi8(
            0, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8, -1, 9, 10, 11, -1,
        ));
        [
            _mm256_shuffle_epi8(a, mask),
            _mm256_shuffle_epi8(_mm256_alignr_epi8::<12>(b, a), mask),
            _mm256_shuffle_epi8(_mm256_alignr_epi8::<8>(c, b), mask),
            _mm256_shuffle_epi8(_mm256_srli_si256::<4>(c), mask),
        ]
    }

    #[target_feature(enable = "avx2")]
    fn load<const SHIFT: i32>(words: &[__m256i], index: usize) -> __m256i {
        let current = words[index];
        if SHIFT == 0 {
            return current;
        }
        let next = _mm256_permute2x128_si256::<0x21>(current, words[index + 1]);
        _mm256_alignr_epi8::<SHIFT>(next, current)
    }

    #[target_feature(enable = "avx2")]
    fn expand<const N: usize, const SHIFT: i32>(words: &[__m256i]) -> [__m256i; 4] {
        match N {
            1 => {
                let a = _mm256_castsi256_si128(words[0]);
                let b = _mm256_extracti128_si256::<1>(words[0]);
                [
                    _mm256_cvtepu8_epi32(a),
                    _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(a)),
                    _mm256_cvtepu8_epi32(b),
                    _mm256_cvtepu8_epi32(_mm_srli_si128::<8>(b)),
                ]
            }
            2 => {
                let a = load::<SHIFT>(words, 0);
                let b = load::<SHIFT>(words, 1);
                [
                    _mm256_cvtepu16_epi32(_mm256_castsi256_si128(a)),
                    _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(a)),
                    _mm256_cvtepu16_epi32(_mm256_castsi256_si128(b)),
                    _mm256_cvtepu16_epi32(_mm256_extracti128_si256::<1>(b)),
                ]
            }
            3 => expand_rgb(words),
            4 => [
                load::<SHIFT>(words, 0),
                load::<SHIFT>(words, 1),
                load::<SHIFT>(words, 2),
                load::<SHIFT>(words, 3),
            ],
            _ => unreachable!(),
        }
    }

    #[target_feature(enable = "avx2")]
    fn accumulate<const N: usize, const SHIFT: i32>(mut words: &[__m256i], stats: &mut Stats) {
        let zero = _mm256_setzero_si256();
        let mut low = _mm256_set1_epi32(255);
        let mut high = zero;
        let extra = usize::from(SHIFT != 0);
        // Four updates per group: 8192 * 4 * 255^2 < i32::MAX per lane.
        while words.len() > extra {
            let count = (words.len() - extra).min(8192 * N);
            let batch = &words[..count + extra];
            words = &words[count..];
            let mut hidden = zero;
            let mut sum = zero;
            let mut squares = zero;
            for block in batch.windows(N + extra).step_by(N) {
                for pixels in expand::<N, SHIFT>(block) {
                    let mut y = if N <= 2 {
                        _mm256_and_si256(pixels, _mm256_set1_epi32(255))
                    } else {
                        let rb = _mm256_and_si256(pixels, _mm256_set1_epi16(255));
                        let ga = _mm256_srli_epi16::<8>(pixels);
                        let weighted = _mm256_add_epi32(
                            _mm256_madd_epi16(rb, _mm256_set1_epi32(299 | (114 << 16))),
                            _mm256_madd_epi16(ga, _mm256_set1_epi32(587)),
                        );
                        // floor(weighted / 1000) = floor((weighted >> 3) / 125).
                        // 33555 * 125 = 2^22 + 71. For x <= 31875, 71*x < 2^22,
                        // so rounding up the reciprocal cannot cross a quotient boundary.
                        let x = _mm256_srli_epi32::<3>(weighted);
                        _mm256_srli_epi32::<22>(_mm256_mullo_epi32(x, _mm256_set1_epi32(33555)))
                    };
                    if N == 2 || N == 4 {
                        let alpha = if N == 2 {
                            _mm256_srli_epi32::<8>(pixels)
                        } else {
                            _mm256_srli_epi32::<24>(pixels)
                        };
                        let transparent = _mm256_cmpeq_epi32(alpha, zero);
                        hidden = _mm256_sub_epi32(hidden, transparent);
                        // Unsigned all-ones cannot lower the minimum.
                        low = _mm256_min_epu32(low, _mm256_or_si256(y, transparent));
                        y = _mm256_andnot_si256(transparent, y);
                    } else {
                        low = _mm256_min_epu32(low, y);
                    }
                    high = _mm256_max_epu32(high, y);
                    sum = _mm256_add_epi32(sum, y);
                    squares = _mm256_add_epi32(squares, _mm256_madd_epi16(y, y));
                }
            }
            let total = |v: __m256i| lanes(v).into_iter().map(u64::from).sum::<u64>();
            stats.visible += (count / N * 32) as u64 - total(hidden);
            stats.sum += total(sum);
            stats.sum_sq += total(squares);
        }
        for v in lanes(low) {
            stats.min_luma = stats.min_luma.min(v as u8);
        }
        for v in lanes(high) {
            stats.max_luma = stats.max_luma.max(v as u8);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn histogram<const N: usize>(bytes: &[u8]) -> Stats {
        let mut bins = [0u64; 256];
        for p in bytes.chunks_exact(N) {
            if (N == 4 && p[3] == 0) || (N == 2 && p[1] == 0) {
                continue;
            }
            let l = if N < 3 {
                usize::from(p[0])
            } else {
                (299 * usize::from(p[0]) + 587 * usize::from(p[1]) + 114 * usize::from(p[2])) / 1000
            };
            bins[l] += 1;
        }
        let mut s = Stats {
            visible: 0,
            min_luma: 255,
            max_luma: 0,
            sum: 0,
            sum_sq: 0,
        };
        for (y, count) in bins.into_iter().enumerate() {
            if count > 0 {
                s.visible += count;
                s.min_luma = s.min_luma.min(y as u8);
                s.max_luma = y as u8;
                s.sum += count * y as u64;
                s.sum_sq += count * y as u64 * y as u64;
            }
        }
        s
    }

    fn fixture(len: usize) -> Vec<u8> {
        let mut state = 17u32;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1664525).wrapping_add(1013904223);
                (state >> 24) as u8
            })
            .collect()
    }

    fn check<const N: usize>(bytes: &[u8]) {
        let expected = histogram::<N>(bytes);
        assert_eq!(scalar::<N>(bytes), expected);
        assert_eq!(measure::<N>(bytes), expected);
    }

    #[test]
    fn formats_unaligned_and_partial_tails() {
        let bytes = fixture(1024);
        for offset in 0..32 {
            for len in 0..=512 {
                let input = &bytes[offset..offset + len];
                check::<1>(input);
                check::<2>(input);
                check::<3>(input);
                check::<4>(input);
            }
        }
    }

    #[test]
    fn transparent_extrema_and_single_visible_pixel() {
        let mut gray = [0, 0, 255, 0].repeat(71);
        check::<2>(&gray);
        for p in 0..gray.len() / 2 {
            gray[2 * p] = 123;
            gray[2 * p + 1] = 1;
            check::<2>(&gray);
            gray[2 * p + 1] = 0;
        }
        let mut bytes = [0, 0, 0, 0, 255, 255, 255, 0].repeat(71);
        check::<4>(&bytes);
        for p in 0..bytes.len() / 4 {
            let mut single = bytes.clone();
            single[p * 4..][..4].copy_from_slice(&[47, 135, 213, 1]);
            check::<4>(&single);
        }
        bytes[3] = 255;
        check::<4>(&bytes);
    }

    #[test]
    fn accumulator_boundaries() {
        let bytes = vec![255; 4 * (8 * 65536 + 17)];
        check::<1>(&bytes);
        check::<2>(&bytes);
        check::<3>(&bytes);
        check::<4>(&bytes);
        let mixed = fixture(bytes.len());
        for offset in 0..4 {
            check::<2>(&mixed[offset..]);
            check::<4>(&mixed[offset..]);
        }
    }

    #[test]
    #[ignore = "local throughput measurement"]
    fn preview_pixel_throughput() {
        use std::{hint::black_box, time::Instant};
        eprintln!("avx2={}", cfg!(target_feature = "avx2"));
        fn bench<const N: usize>(label: &str, mixed_alpha: bool) {
            let mut storage = fixture(512 * 512 * N + 32);
            let offset = storage.as_ptr().align_offset(32) + usize::from(mixed_alpha);
            let data = &mut storage[offset..offset + 512 * 512 * N];
            if N == 2 || N == 4 {
                for p in data.chunks_exact_mut(N) {
                    p[N - 1] = if mixed_alpha && p[N - 1] < 128 {
                        0
                    } else {
                        255
                    };
                }
            }
            let expected = histogram::<N>(data);
            for (name, f) in [
                ("histogram", histogram::<N> as fn(&[u8]) -> Stats),
                ("scalar", scalar::<N>),
                ("measure", measure::<N>),
            ] {
                assert_eq!(f(data), expected);
                let start = Instant::now();
                for _ in 0..128 {
                    black_box(f(black_box(data)));
                }
                eprintln!(
                    "{label} {name} {:.1} Mpixel/s",
                    128.0 * 512.0 * 512.0 / start.elapsed().as_secs_f64() / 1e6
                );
            }
        }
        bench::<1>("L", false);
        bench::<2>("LA opaque", false);
        bench::<2>("LA mixed +1", true);
        bench::<3>("RGB", false);
        bench::<4>("RGBA opaque", false);
        bench::<4>("RGBA mixed +1", true);
    }
}
