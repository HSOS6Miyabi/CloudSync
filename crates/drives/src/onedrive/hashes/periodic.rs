//! Each Graph QuickXorHash period spans five 32-byte vectors.
pub(super) const PERIOD: usize = 160;

#[repr(C, align(32))]
struct Aligned([u8; PERIOD]);

fn split_aligned(input: &[u8], width: usize) -> (&[u8], &[u8]) {
    input.split_at(input.as_ptr().align_offset(width).min(input.len()))
}

pub(super) fn fold(bytes: &[u8]) -> (&[u8], [u8; PERIOD], &[u8]) {
    // Split cache-line loads lost throughput in the unaligned benchmark.
    // Use the wider path only for the measured, aligned transfer sizes.
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    if (65_536..=1_048_576).contains(&bytes.len())
        && std::is_x86_feature_detected!("avx512f")
    {
        let (head, body) = split_aligned(bytes, 64);
        // SAFETY: The body starts at a cache line and AVX512F is enabled.
        let (sum, tail) = unsafe { wide(body) };
        return (head, sum, tail);
    }
    regular(bytes)
}

fn regular(bytes: &[u8]) -> (&[u8], [u8; PERIOD], &[u8]) {
    let (head, bytes) = split_aligned(bytes, 32);
    let mut chunks = bytes.chunks_exact(PERIOD);
    let mut folded = Aligned([0; PERIOD]);
    #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
    {
        use std::arch::x86_64::*;
        // SAFETY: 160-byte periods preserve the aligned start. Each
        // input period and the aligned output span exactly five vectors.
        unsafe {
            let mut sums = [_mm256_setzero_si256(); 5];
            for chunk in &mut chunks {
                for (i, sum) in sums.iter_mut().enumerate() {
                    let v = _mm256_load_si256(chunk.as_ptr().add(32 * i).cast());
                    *sum = _mm256_xor_si256(*sum, v);
                }
            }
            for (i, sum) in sums.into_iter().enumerate() {
                _mm256_store_si256(folded.0.as_mut_ptr().add(32 * i).cast(), sum);
            }
        }
    }
    #[cfg(not(all(target_arch = "x86_64", target_feature = "avx2")))]
    for chunk in &mut chunks {
        for (dest, byte) in folded.0.iter_mut().zip(chunk) {
            *dest ^= byte;
        }
    }
    (head, folded.0, chunks.remainder())
}

#[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
#[target_feature(enable = "avx512f")]
unsafe fn wide(bytes: &[u8]) -> ([u8; PERIOD], &[u8]) {
    use std::arch::x86_64::*;
    let mut pairs = bytes.chunks_exact(2 * PERIOD);
    let mut sums = [_mm512_setzero_si512(); 5];
    let mut out = Aligned([0; PERIOD]);
    // Each aligned pair has 5 full 64-byte vectors. A lone period has 5 32-byte
    // vectors. The partial period remains borrowed, never read or padded here.
    unsafe {
        for pair in &mut pairs {
            for (i, s) in sums.iter_mut().enumerate() {
                *s = _mm512_xor_si512(*s, _mm512_load_si512(pair.as_ptr().add(i * 64).cast()));
            }
        }
        // Ten consecutive 32-byte lanes [ab cd ef gh ij] fold into
        // [a^f b^g c^h d^i e^j]. Extracting 4x64 only needs AVX512F.
        let lo = sums.map(|v| _mm512_castsi512_si256(v));
        let hi = sums.map(|v| _mm512_extracti64x4_epi64::<1>(v));
        let mut folded = [
            _mm256_xor_si256(lo[0], hi[2]),
            _mm256_xor_si256(hi[0], lo[3]),
            _mm256_xor_si256(lo[1], hi[3]),
            _mm256_xor_si256(hi[1], lo[4]),
            _mm256_xor_si256(lo[2], hi[4]),
        ];
        let mut tail = pairs.remainder();
        if let Some((last, rest)) = tail.split_at_checked(PERIOD) {
            for (i, s) in folded.iter_mut().enumerate() {
                *s = _mm256_xor_si256(*s, _mm256_load_si256(last.as_ptr().add(i * 32).cast()));
            }
            tail = rest;
        }
        for (i, s) in folded.into_iter().enumerate() {
            _mm256_store_si256(out.0.as_mut_ptr().add(i * 32).cast(), s);
        }
        (out.0, tail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aligned_and_split_lines_match_the_same_periods() {
        let raw: Vec<_> = (0..1_048_704).map(|i| (i * 181 % 251) as u8).collect();
        let aligned = &raw[raw.as_ptr().align_offset(64)..];
        for offset in 0..64 {
            for n in [320, 321, 65535, 65536, 65600, 65601, 65760, 1048576, 1048577] {
                let input = &aligned[offset..offset + n];
                let (head, actual, tail) = fold(input);
                let body = &input[head.len()..];
                assert!(head.len() < 64 && std::ptr::eq(head, &input[..head.len()]));
                assert_eq!(body.as_ptr().align_offset(32), 0);
                #[cfg(all(target_arch = "x86_64", target_feature = "avx2"))]
                if (65_536..=1_048_576).contains(&n) && std::is_x86_feature_detected!("avx512f") {
                    assert_eq!(body.as_ptr().align_offset(64), 0);
                }
                let end = body.len() / PERIOD * PERIOD;
                let mut expected = [0; PERIOD];
                for (i, b) in body[..end].iter().enumerate() {
                    expected[i % PERIOD] ^= b;
                }
                assert_eq!(actual, expected);
                assert!(std::ptr::eq(tail, &body[end..]));
            }
        }
    }
}
