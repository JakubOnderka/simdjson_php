#ifndef SIMDJSON_VECTOR8_TARGET_AVX512_H
#define SIMDJSON_VECTOR8_TARGET_AVX512_H

#include <stdint.h>
#include <immintrin.h>

#define SIMDJSON_TARGET_AVX512 __attribute__((target("avx512bw")))
#define SIMDJSON_AVX512_SIZE sizeof(__m512i)

#define simdjson_avx512_or(_v1, _v2) ((_v1) | (_v2))
#define simdjson_avx512_eq _mm512_cmpeq_epi8_mask
#define simdjson_avx512_broadcast _mm512_set1_epi8
#define simdjson_avx512_has_le(_v1, _v2) _mm512_cmple_epu8_mask((_v1), (_v2))
#define simdjson_avx512_to_bitmask(_v) (_v)

struct simdjson_avx512 {
    __m512i chunk;
    typedef __mmask64 bits_t;

    SIMDJSON_TARGET_AVX512 inline void load(const uint8_t *s) {
        chunk = _mm512_loadu_si512((const void *) s);
    }

    SIMDJSON_TARGET_AVX512 inline void store(uint8_t *s) {
        _mm512_storeu_si512((void *) s, chunk);
    }

    SIMDJSON_TARGET_AVX512 inline bits_t escape_bits() const {
        auto has_control = simdjson_avx512_has_le(chunk, simdjson_avx512_broadcast(0x1F));
        auto has_quote = simdjson_avx512_eq(chunk, simdjson_avx512_broadcast((unsigned char) '"'));
        auto has_backslash = simdjson_avx512_eq(chunk, simdjson_avx512_broadcast((unsigned char) '\\'));
        return simdjson_avx512_or(simdjson_avx512_or(has_control, has_quote), has_backslash);
    }

    // True if any byte in the four chunks needs escaping; combines their escape
    // bits and extracts a bitmask once. Only scalars cross this boundary, so it
    // is usable from the shared template where vectors of the backend type may
    // not be passed or returned.
    static SIMDJSON_TARGET_AVX512 inline bool any_escaping(const simdjson_avx512 &a, const simdjson_avx512 &b,
                                                           const simdjson_avx512 &c, const simdjson_avx512 &d) {
        auto bits = simdjson_avx512_or(simdjson_avx512_or(a.escape_bits(), b.escape_bits()),
                                       simdjson_avx512_or(c.escape_bits(), d.escape_bits()));
        return simdjson_avx512_to_bitmask(bits) != 0;
    }

    SIMDJSON_TARGET_AVX512 inline uint64_t needs_escaping() {
        return simdjson_avx512_to_bitmask(escape_bits());
    }

    SIMDJSON_TARGET_AVX512 inline uint64_t escape_index(uint64_t mask) {
        return __builtin_ctzll(mask);
    }

    SIMDJSON_TARGET_AVX512 inline uint64_t escape_count(uint64_t mask) {
        return __builtin_popcountll(mask);
    }

    SIMDJSON_TARGET_AVX512 inline uint64_t escape_index_after(uint64_t mask, uint64_t from) {
        if (from >= 64) return 64;
        mask >>= from;
        return mask ? from + __builtin_ctzll(mask) : 64;
    }
};

#endif //SIMDJSON_VECTOR8_TARGET_AVX512_H
