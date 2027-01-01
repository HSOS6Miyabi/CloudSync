//! Exact compression-gate counts. Keep the SDK free of unsafe code.

pub(super) fn counts(sample: &[u8]) -> [usize; 256] {
    let mut bins = [0usize; 256];
    // A scatter-add would drop repeated indices. Probe the first cache
    // line once; ordinary samples immediately take the single-table path.
    if sample.len() >= 128 {
        let (head, body) = sample.split_at(sample.as_ptr().align_offset(64));
        let repeated = [body[0]; 64];
        let mut lines = body.chunks_exact(64);
        if lines.all(|line| line == repeated) {
            bins[body[0] as usize] = body.len() - lines.remainder().len();
            for &b in head.iter().chain(lines.remainder()) {
                bins[b as usize] += 1;
            }
            return bins;
        }
    }
    for &b in sample {
        bins[b as usize] += 1;
    }
    bins
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_bins_match_scalar_for_unaligned_samples_and_runs() {
        let mut bytes: Vec<_> = (0..66_000).map(|i| (i * 181 % 257) as u8).collect();
        bytes[299..7022].fill(255);
        assert_eq!(counts(&[33; 65536])[33], 65536);
        let mut tail = [13; 129];
        tail[128] = 17;
        assert_eq!(counts(&tail)[13], 128);
        assert_eq!(counts(&tail)[17], 1);
        for n in [0, 127, 128, 1023, 1024, 1031, 65536] {
            for offset in 0..64 {
                let input = &bytes[offset..offset + n];
                let mut expected = [0; 256];
                for &byte in input {
                    expected[byte as usize] += 1;
                }
                assert_eq!(counts(input), expected);
            }
        }
    }
}
