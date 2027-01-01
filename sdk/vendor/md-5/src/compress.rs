cfg_if::cfg_if! {
    if #[cfg(md5_backend = "soft")] {
        mod soft;
        use soft::compress as compress_inner;
    } else if #[cfg(target_arch = "x86_64")] {
        mod soft;
        cpufeatures::new!(has_bmi1, "bmi1");

        // CloudSync: compile the same upstream rounds with ANDN available.
        // SHA-NI does not implement MD5. AVX2 alone does not prove BMI1.
        #[target_feature(enable = "bmi1")]
        unsafe fn bmi1(state: &mut [u32; 4], blocks: &[[u8; 64]]) {
            soft::compress(state, blocks);
        }

        fn compress_inner(state: &mut [u32; 4], blocks: &[[u8; 64]]) {
            if has_bmi1::get() {
                // SAFETY: cached CPUID confirms the only extra target feature.
                unsafe { bmi1(state, blocks) }
            } else {
                soft::compress(state, blocks);
            }
        }
    } else if #[cfg(target_arch = "loongarch64")] {
        mod loongarch64_asm;
        use loongarch64_asm::compress as compress_inner;
    } else {
        mod soft;
        use soft::compress as compress_inner;
    }
}

/// MD5 compression function
pub fn compress(state: &mut [u32; 4], blocks: &[[u8; 64]]) {
    compress_inner(state, blocks)
}
