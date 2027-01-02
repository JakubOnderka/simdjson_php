#ifndef SIMDJSON_VECTOR8_TARGET_AVX2_H
#define SIMDJSON_VECTOR8_TARGET_AVX2_H

#include <stdint.h>
#include <x86intrin.h>

#define SIMDJSON_TARGET_AVX2 __attribute__((target("avx2")))
#define SIMDJSON_AVX2_SIZE sizeof(__m256i)

#define simdjson_avx2_or _mm256_or_si256
#define simdjson_avx2_eq _mm256_cmpeq_epi8
#define simdjson_avx2_broadcast _mm256_set1_epi8
#define simdjson_avx2_has_le(_v1, _v2) _mm256_cmpeq_epi8(_mm256_max_epu8(_v1, _v2), _v2)
#define simdjson_avx2_to_bitmask(_v) _mm256_movemask_epi8(_v)

struct simdjson_avx2 {
    __m256i chunk;
    typedef __m256i bits_t;

    SIMDJSON_TARGET_AVX2 inline void load(const uint8_t *s) {
        chunk = _mm256_loadu_si256((const __m256i *) s);
    }

    SIMDJSON_TARGET_AVX2 inline void store(uint8_t *s) {
        _mm256_storeu_si256((__m256i*)s, chunk);
    }

    SIMDJSON_TARGET_AVX2 inline bits_t escape_bits() const {
        auto has_control = simdjson_avx2_has_le(chunk, simdjson_avx2_broadcast(0x1F));
        auto has_quote = simdjson_avx2_eq(chunk, simdjson_avx2_broadcast((unsigned char) '"'));
        auto has_backslash = simdjson_avx2_eq(chunk, simdjson_avx2_broadcast((unsigned char) '\\'));
        return simdjson_avx2_or(simdjson_avx2_or(has_control, has_quote), has_backslash);
    }

    // True if any byte in the four chunks needs escaping; combines their escape
    // bits and extracts a bitmask once. Only scalars cross this boundary, so it
    // is usable from the shared template where vectors of the backend type may
    // not be passed or returned.
    static SIMDJSON_TARGET_AVX2 inline bool any_escaping(const simdjson_avx2 &a, const simdjson_avx2 &b,
                                                         const simdjson_avx2 &c, const simdjson_avx2 &d) {
        auto bits = simdjson_avx2_or(simdjson_avx2_or(a.escape_bits(), b.escape_bits()),
                                     simdjson_avx2_or(c.escape_bits(), d.escape_bits()));
        return simdjson_avx2_to_bitmask(bits) != 0;
    }

    SIMDJSON_TARGET_AVX2 inline uint64_t needs_escaping() {
        return simdjson_avx2_to_bitmask(escape_bits());
    }

    SIMDJSON_TARGET_AVX2 inline uint64_t escape_index(uint64_t mask) {
        return __builtin_ctzll(mask);
    }

    SIMDJSON_TARGET_AVX2 inline uint64_t escape_count(uint64_t mask) {
        return __builtin_popcountll(mask & 0xFFFFFFFFULL);
    }

    SIMDJSON_TARGET_AVX2 inline uint64_t escape_index_after(uint64_t mask, uint64_t from) {
        // movemask yields a sign-extended int; mask off bits above the chunk
        if (from >= 32) return 32;
        mask = (mask >> from) & 0xFFFFFFFFULL;
        return mask ? from + __builtin_ctzll(mask) : 32;
    }
};

#endif //SIMDJSON_VECTOR8_TARGET_AVX2_H
