#pragma once
#include <windows.h>
#include <cstdint>
#include <string>
#include "blake3/blake3.h"

inline std::string cloudsync_blake3_finish(const blake3_hasher& state) {
    std::uint8_t hash[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(&state, hash, sizeof hash);
    constexpr char digits[] = "0123456789abcdef";
    std::string result(sizeof hash * 2, '0');
    for (size_t i = 0; i < sizeof hash; ++i) {
        result[i*2] = digits[hash[i] >> 4];
        result[i*2 + 1] = digits[hash[i] & 15];
    }
    return result;
}

inline std::string cloudsync_blake3_hex(const std::uint8_t* data, std::size_t size) {
    blake3_hasher state;
    blake3_hasher_init(&state);
    blake3_hasher_update(&state, data, size);
    return cloudsync_blake3_finish(state);
}

// Caller owns the synchronous, locked file at offset zero. Read exactly the
// approved length and prove EOF. Never reopen a verification target by path.
inline std::string cloudsync_blake3_file_hex(HANDLE file, std::uint64_t expected) {
    blake3_hasher state;
    blake3_hasher_init(&state);
    alignas(32) std::uint8_t buffer[64 * 1024];
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(file, buffer, sizeof buffer, &n, nullptr) || n > expected) return {};
        if (!n) return expected == 0 ? cloudsync_blake3_finish(state) : std::string{};
        blake3_hasher_update(&state, buffer, n);
        expected -= n;
    }
}
