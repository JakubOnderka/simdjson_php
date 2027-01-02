#ifndef SIMDJSON_VECTOR8_H
#define SIMDJSON_VECTOR8_H

// SSE2
#ifdef __SSE2__
#include <emmintrin.h>

#define simdjson_vector8_broadcast _mm_set1_epi8
#define simdjson_vector8_eq _mm_cmpeq_epi8
#define simdjson_vector8_or _mm_or_si128
#define simdjson_vector8_has_le(_v1, _v2) _mm_cmpeq_epi8(_mm_max_epu8(_v1, _v2), _v2)
#define simdjson_vector8_to_bitmask(_v) _mm_movemask_epi8(_v)
#endif

// NEON
#if defined(__aarch64__) || defined(_M_ARM64)
#include <arm_neon.h>

#define simdjson_vector8_broadcast vdupq_n_u8
#define simdjson_vector8_eq vceqq_u8
#define simdjson_vector8_or vorrq_u8
#define simdjson_vector8_has_le vcleq_u8
#define simdjson_vector8_to_bitmask(_v) vget_lane_u64(vreinterpret_u64_u8(vshrn_n_u16(vreinterpretq_u16_u8(_v), 4)), 0)
#endif


struct simdjson_vector8 {
#ifdef __SSE2__
    __m128i chunk;
    typedef __m128i bits_t;
#elif defined(__aarch64__) || defined(_M_ARM64)
    uint8x16_t chunk;
    typedef uint8x16_t bits_t;
#endif

    inline void load(const uint8_t *s) {
#ifdef __SSE2__
        chunk = _mm_loadu_si128((const __m128i *) s);
#elif defined(__aarch64__) || defined(_M_ARM64)
        chunk = vld1q_u8(s);
#endif
    }

    inline void store(uint8_t *s) {
#ifdef __SSE2__
        _mm_storeu_si128((__m128i*)s, chunk);
#elif defined(__aarch64__) || defined(_M_ARM64)
        vst1q_u8(s, chunk);
#endif
    }

    // Escape flags per byte before bitmask extraction
    inline bits_t escape_bits() const {
        auto has_control = simdjson_vector8_has_le(chunk, simdjson_vector8_broadcast(0x1F));
        auto has_quote = simdjson_vector8_eq(chunk, simdjson_vector8_broadcast((unsigned char) '"'));
        auto has_backslash = simdjson_vector8_eq(chunk, simdjson_vector8_broadcast((unsigned char) '\\'));
        return simdjson_vector8_or(simdjson_vector8_or(has_control, has_quote), has_backslash);
    }

    // True if any byte in the four chunks needs escaping; combines their escape
    // bits and extracts a bitmask once. Only scalars cross this boundary, so it
    // is usable from the shared template where vectors of the backend type may
    // not be passed or returned.
    static inline bool any_escaping(const simdjson_vector8 &a, const simdjson_vector8 &b,
                                    const simdjson_vector8 &c, const simdjson_vector8 &d) {
        auto bits = simdjson_vector8_or(simdjson_vector8_or(a.escape_bits(), b.escape_bits()),
                                        simdjson_vector8_or(c.escape_bits(), d.escape_bits()));
        return simdjson_vector8_to_bitmask(bits) != 0;
    }

    inline uint64_t needs_escaping() {
        return simdjson_vector8_to_bitmask(escape_bits());
    }

    inline uint64_t escape_index(uint64_t mask) {
#ifdef __SSE2__
        return __builtin_ctzll(mask);
#elif defined(__aarch64__) || defined(_M_ARM64)
        return __builtin_ctzll(mask) / 4;
#endif
    }

    // Number of bytes in the chunk that need escaping
    inline uint64_t escape_count(uint64_t mask) {
#ifdef __SSE2__
        return __builtin_popcountll(mask & 0xFFFF);
#elif defined(__aarch64__) || defined(_M_ARM64)
        return __builtin_popcountll(mask) / 4;
#endif
    }

    // Byte index of the first escape at or after `from` (16 if none)
    inline uint64_t escape_index_after(uint64_t mask, uint64_t from) {
#ifdef __SSE2__
        // movemask yields a sign-extended int; mask off bits above the chunk
        if (from >= 16) return 16;
        mask = (mask >> from) & 0xFFFF;
        return mask ? from + __builtin_ctzll(mask) : 16;
#elif defined(__aarch64__) || defined(_M_ARM64)
        if (from >= 16) return 16;
        mask >>= from * 4;
        return mask ? from + __builtin_ctzll(mask) / 4 : 16;
#endif
    }
};

#endif //SIMDJSON_VECTOR8_H
