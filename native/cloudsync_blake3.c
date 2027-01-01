// Compile the upstream C hasher with fixed backends. The installer owns the
// x64 AVX2 admission check. Never probe CPU features in Explorer extensions.
#include "blake3/blake3_impl.h"
#if defined(IS_X86_64)
#define blake3_compress_in_place blake3_compress_in_place_sse41
#define blake3_compress_xof blake3_compress_xof_sse41
#define blake3_hash_many blake3_hash_many_avx2
#define blake3_simd_degree() 8
#else
#define blake3_compress_in_place blake3_compress_in_place_portable
#define blake3_compress_xof blake3_compress_xof_portable
#if BLAKE3_USE_NEON
#define blake3_hash_many blake3_hash_many_neon
#define blake3_simd_degree() 4
#else
#define blake3_hash_many blake3_hash_many_portable
#define blake3_simd_degree() 1
#endif
#endif

// The scalar-output loop from upstream blake3_dispatch.c uses the same
// single-block backend as the hasher. Only AVX-512 has a separate XOF kernel.
void blake3_xof_many(const uint32_t cv[8], const uint8_t block[BLAKE3_BLOCK_LEN],
                     uint8_t block_len, uint64_t counter, uint8_t flags,
                     uint8_t out[64], size_t outblocks) {
    for (size_t i = 0; i < outblocks; ++i)
        blake3_compress_xof(cv, block, block_len, counter + i, flags, out + 64*i);
}
#include "blake3/blake3.c"
