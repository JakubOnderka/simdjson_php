/*
  +----------------------------------------------------------------------+
  | Copyright (c) The PHP Group                                          |
  +----------------------------------------------------------------------+
  | This source file is subject to version 3.01 of the PHP license,      |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | https://www.php.net/license/3_01.txt                                 |
  | If you did not receive a copy of the PHP license and are unable to   |
  | obtain it through the world-wide-web, please send a note to          |
  | license@php.net so we can mail you a copy immediately.               |
  +----------------------------------------------------------------------+
  | Author: Omar Kilani <omar@php.net>                                   |
  |         Jakub Zelenka <bukka@php.net>                                |
  +----------------------------------------------------------------------+
*/

#ifdef HAVE_CONFIG_H
#include <config.h>
#endif

extern "C" {
#include "php.h"
#include "zend_smart_str.h"
#include "zend_portability.h"
#include <zend_exceptions.h>
#include "ext/json/php_json.h" /* For php_json_serializable_ce */
#include "ext/spl/spl_fixedarray.h" /* For spl_ce_SplFixedArray */
#if PHP_VERSION_ID >= 80400
#include "zend_property_hooks.h"
#include "zend_lazy_objects.h"
#endif
}

#include "php_simdjson.h"
#include "simdjson_encoder.h"

// Define SIMDJSON_NO_SIMD_ENCODER (for example CXXFLAGS=-DSIMDJSON_NO_SIMD_ENCODER) to build the generic encoder
#ifndef SIMDJSON_NO_SIMD_ENCODER
#  if defined(__SSE2__)
#    define SIMDJSON_ENCODER_SSE2 1
#  endif
#  if defined(__SSE2__) || defined(__aarch64__) || defined(_M_ARM64)
#    define SIMDJSON_ENCODER_VECTOR8 1
#  endif
#endif

#include "simdjson_integer_writer.h"
#ifdef SIMDJSON_ENCODER_VECTOR8
#include "simdjson_vector8.h"
#endif
#ifdef SIMDJSON_ENCODER_SSE2
#include "simdjson_avx2.h"
#include "simdjson_avx512.h"
#endif
#include "simdjson.h"
#include "simdjson_compatibility.h"
#include "simdjson_smart_str.h"
#include "simdutf.h"

static zend_always_inline bool simdjson_check_stack_limit(void) {
#ifdef ZEND_CHECK_STACK_LIMIT
	return zend_call_stack_overflowed(EG(stack_limit));
#else
	return false;
#endif
}

static inline void simdjson_pretty_print_colon(smart_str *buf, const simdjson_encoder *encoder) {
	if (encoder->options & SIMDJSON_PRETTY_PRINT) {
		simdjson_smart_str_appendl(buf, ": ", 2);
	} else {
		simdjson_smart_str_appendc(buf, ':');
    }
}

static inline void simdjson_pretty_print_nl_ident(smart_str *buf, const simdjson_encoder *encoder) {
  	char *next;
	const char *whitespace = "\n                                ";

	if (encoder->options & SIMDJSON_PRETTY_PRINT) {
		next = simdjson_smart_str_extend(buf, 4 * encoder->depth + 1);
        if (EXPECTED(encoder->depth <= 8)) {
        	memcpy(next, whitespace, encoder->depth * 4 + 1);
        } else {
            memcpy(next, whitespace, 8 * 4 + 1);
        	next += 8 * 4 + 1;
			for (size_t i = 8; i < encoder->depth; ++i) {
	            memcpy(next, "    ", 4);
	            next += 4;
			}
        }
	}
}

static inline void simdjson_append_double(smart_str *buf, double d) {
    // to_chars over-writes the output with fixed-size copies, so it requires to_chars_buffer_size bytes
    char *output = simdjson_smart_str_alloc(buf, simdjson::internal::to_chars_buffer_size);
    char *end = simdjson::internal::to_chars(output, nullptr, d);
    // HACK: simdjson to_chars method always add .0 at end of string. If output string contains '.0' at the end,
    // remove it to use the same behaviour as PHP php_gcvt
    if (*(end - 2) == '.' && *(end - 1) == '0') {
        end -= 2;
    }
    ZSTR_LEN(buf->s) += end - output;
}

static inline void simdjson_append_long(smart_str *buf, zend_long number) {
    char *output = simdjson_smart_str_alloc(buf, strlen("-9223372036854775807"));
    char *end = simdjson_write_int_jeaiii(output, number);
    ZSTR_LEN(buf->s) += end - output;
}

static inline void simdjson_append_number_index(smart_str *buf, zend_long index) {
    char *output = simdjson_smart_str_alloc(buf, strlen("-9223372036854775807") + 2);
    *output++ = '"';
    char *end = simdjson_write_int_jeaiii(output, index);
    *end = '"';
    ZSTR_LEN(buf->s) += end - output + 2;
}

static zend_always_inline size_t simdjson_append_escape(char *buf, char c) {
	auto append = simdjson_escape[c];
	memcpy(buf, append.str, SIMDJSON_ENCODER_ESCAPE_LENGTH);
	return append.len;
}

#define SIDMJSON_ZSTR_ALLOC(_size) \
    do { \
        const size_t requested = (_size); \
        const size_t used = static_cast<size_t>(output - ZSTR_VAL(buf->s)); \
        if (UNEXPECTED(requested > buf->a - used)) { \
            ZSTR_LEN(buf->s) = used; \
            simdjson_smart_str_erealloc(buf, used + requested); \
            output = ZSTR_VAL(buf->s) + used; \
        } \
    } while (0); \

#ifdef SIMDJSON_ENCODER_VECTOR8
template<typename T>
static zend_always_inline void simdjson_escape_long_string(smart_str *buf, const char *s, size_t len) {
    T chunk;
    const char* start = s;
    const size_t vlen = len & (int) (~(sizeof(chunk) - 1)); // max length that can be processed in chunk mode
    char *output;

	output = simdjson_smart_str_alloc(buf, len + 2);
    *output++ = '"';

    unsigned batch_wait = 0, batch_stride = 0;

    // Iterate input string in chunks
	while (s < start + vlen) {
        uint64_t needs_escaping;
        // Check four chunks together: copy them ahead unconditionally and combine
        // their escape bits into a single vector-to-GPR extraction and branch, which
        // amortizes the extraction latency that dominates the clean loop.
        if (batch_wait == 0 && EXPECTED(s + sizeof(chunk) * 4 <= start + vlen)) {
            SIDMJSON_ZSTR_ALLOC(sizeof(chunk) * 8);
            T c0, c1, c2, c3;
            c0.load((const uint8_t *) s);
            c1.load((const uint8_t *) s + sizeof(chunk));
            c2.load((const uint8_t *) s + sizeof(chunk) * 2);
            c3.load((const uint8_t *) s + sizeof(chunk) * 3);
            c0.store((uint8_t *) output);
            c1.store((uint8_t *) output + sizeof(chunk));
            c2.store((uint8_t *) output + sizeof(chunk) * 2);
            c3.store((uint8_t *) output + sizeof(chunk) * 3);
            if (EXPECTED(!T::any_escaping(c0, c1, c2, c3))) {
                output += sizeof(chunk) * 4;
                s += sizeof(chunk) * 4;
                batch_stride = 0;
                continue;
            }
            // Batch contains escapes: locate the first offending chunk (rare path,
            // four extra extractions). Clean chunks in front were copied correctly
            // by the speculative stores, so consume them and resume from the dirty
            // chunk without reprocessing.
            uint64_t m0 = c0.needs_escaping();
            uint64_t m1 = m0 ? 0 : c1.needs_escaping();
            uint64_t m2 = (m0 | m1) ? 0 : c2.needs_escaping();
            size_t idx = (m0 | m1 | m2) ? (m0 ? 0 : (m1 ? 1 : 2)) : 3;
            needs_escaping = idx == 0 ? m0 : (idx == 1 ? m1 : (idx == 2 ? m2 : c3.needs_escaping()));
            switch (idx) {
                case 0: chunk = c0; break;
                case 1: chunk = c1; break;
                case 2: chunk = c2; break;
                default: chunk = c3; break;
            }
            s += sizeof(chunk) * idx;
            output += sizeof(chunk) * idx;
            // Escalate the cooldown so strings with dense or batch-aligned escapes
            // retry batching at exponentially larger strides instead of paying the
            // failed-attempt cost at a fixed rate
            if (batch_stride < 16384) {
                batch_stride = batch_stride ? batch_stride * 2 : 2048;
            }
            batch_wait = batch_stride;
            goto process_chunk;
        } else if (batch_wait > 0) {
            batch_wait--;
        }

		// Load chars to vector
		chunk.load((const uint8_t *) s);
		// Check chunk if contains char that needs to be escaped
        needs_escaping = chunk.needs_escaping();

process_chunk:
		if (EXPECTED(!needs_escaping)) {
            // If no escape char found, store chunk in output buffer and move buffer pointer
            ZEND_ASSERT(output + sizeof(chunk) <= ZSTR_VAL(buf->s) + buf->a);
			chunk.store((uint8_t*)output);
            output += sizeof(chunk);
            s += sizeof(chunk);
		} else {
            // Allocate enough space for escaped chunk + rest of unescaped string, plus one
            // chunk of slack so the loop below may over-copy instead of size-dispatching
            SIDMJSON_ZSTR_ALLOC((sizeof(chunk) * (SIMDJSON_ENCODER_ESCAPE_LENGTH + 1)) + (start + len - s));

            // Store the whole chunk from the register we already hold: bytes before the
            // first escape are final, the rest is overwritten by the loop below. Avoids a
            // variable-size memcpy dispatch per dirty chunk; capacity was just ensured.
            chunk.store((uint8_t *) output);
            size_t j = chunk.escape_index(needs_escaping);
            output += j;
            s += j;

            // Sparse chunk: walk escape positions from the mask and copy clean runs
            // whole (8-byte word for short runs, vector for long); dense chunk: plain
            // per-byte table loop, whose lower per-byte cost beats the mask walk
            if (EXPECTED(chunk.escape_count(needs_escaping) < 4)) {
                for (;;) {
                    output += simdjson_append_escape(output, *s++);
                    j++;
                    size_t jn = chunk.escape_index_after(needs_escaping, j);
                    size_t run = jn - j;
                    if (run > 0) {
                        size_t wide = run > 8 ? sizeof(chunk) : 8;
                        if (EXPECTED((size_t)(start + len - s) >= wide)) {
                            if (run > 8) {
                                chunk.load((const uint8_t *) s);
                                chunk.store((uint8_t *) output);
                            } else {
                                uint64_t word;
                                memcpy(&word, s, sizeof(word));
                                memcpy(output, &word, sizeof(word));
                            }
                        } else {
                            memcpy(output, s, run);
                        }
                        output += run;
                        s += run;
                    }
                    if (jn == sizeof(chunk)) break;
                    j = jn;
                }
            } else {
                for (; j < sizeof(chunk); j++) {
                    char c = *s++;
                    if (EXPECTED(simdjson_need_escaping[(uint8_t)c] == 0)) {
                        *output++ = c;
                    } else {
                        output += simdjson_append_escape(output, c);
                    }
                }
            }
        }
	}

    // Ensure that buf contains enough space that we can call unsafe methods
    SIDMJSON_ZSTR_ALLOC(sizeof(chunk) * SIMDJSON_ENCODER_ESCAPE_LENGTH + 1);

    if (s < start + len) {
        // Check the rest by overlapping chunk. If there is nothing to escape in the whole chunk, copy rest at once
        chunk.load((const uint8_t *) start + len - sizeof(chunk));
        if (EXPECTED(!chunk.needs_escaping())) {
            size_t rest = start + len - s;
            memcpy(output, s, rest);
            output += rest;
            s += rest;
        } else {
            // Finish last chars of string
            while (s < start + len) {
                char c = *s++;
                if (EXPECTED(simdjson_need_escaping[(uint8_t)c] == 0)) {
                    *output++ = c;
                } else {
                    output += simdjson_append_escape(output, c);
                }
            }
        }
    }

    *output++ = '"';

    ZSTR_LEN(buf->s) = output - ZSTR_VAL(buf->s);
}
#endif

#ifdef SIMDJSON_ENCODER_SSE2
static zend_always_inline bool simdjson_avx2_supported() {
#ifdef __AVX2__
    return true;
#endif

    return __builtin_cpu_supports("avx2"); // check support in runtime
}

static zend_always_inline bool simdjson_avx512_supported() {
#ifdef __AVX512BW__
    return true;
#endif

    return __builtin_cpu_supports("avx512bw"); // check support in runtime
}

SIMDJSON_TARGET_AVX2 static inline void simdjson_escape_long_string_avx2(smart_str *buf, const char *s, size_t len) {
	simdjson_escape_long_string<simdjson_avx2>(buf, s, len);
}

SIMDJSON_TARGET_AVX512 static inline void simdjson_escape_long_string_avx512(smart_str *buf, const char *s, size_t len) {
    simdjson_escape_long_string<simdjson_avx512>(buf, s, len);
}
#endif

// Check if any byte in 8 bytes word needs to be escaped (is less than 0x20, '"' or '\\')
static zend_always_inline bool simdjson_word_needs_escaping(uint64_t w) {
    const uint64_t ones = 0x0101010101010101ULL;
    const uint64_t high = 0x8080808080808080ULL;
    uint64_t quote = w ^ (ones * '"');
    uint64_t backslash = w ^ (ones * '\\');
    uint64_t found = ((w - ones * 0x20) & ~w) | ((quote - ones) & ~quote) | ((backslash - ones) & ~backslash);
    return (found & high) != 0;
}

static zend_always_inline void simdjson_escape_short_string(smart_str *buf, const char *s, size_t len) {
    const char *end = s + len;

    if (len >= 8) {
        // Check whole string by 8 bytes words, the last word overlaps the previous one when len is not multiple of 8
        const char *p = s;
        uint64_t word;
        for (; p + 8 < end; p += 8) {
            memcpy(&word, p, 8);
            if (UNEXPECTED(simdjson_word_needs_escaping(word))) {
                goto non_clean;
            }
        }
        memcpy(&word, end - 8, 8);
        if (EXPECTED(!simdjson_word_needs_escaping(word))) {
            char *output = simdjson_smart_str_alloc(buf, len + 2);
            *output++ = '"';
            if (EXPECTED(len <= 16)) {
                memcpy(output, s, 8);
                memcpy(output + len - 8, end - 8, 8);
            } else {
                memcpy(output, s, len);
            }
            output[len] = '"';
            ZSTR_LEN(buf->s) += len + 2;
            return;
        }
    }

non_clean:
    // For short strings allocate maximum possible string length, so we can write directly to output buffer
    char *output = simdjson_smart_str_alloc(buf, len * 6 + 4);

    *output++ = '"';
    while (s < end) {
        char c = *s++;
        if (EXPECTED(simdjson_need_escaping[(uint8_t)c] == 0)) {
            *output++ = c;
        } else {
            output += simdjson_append_escape(output, c);
        }
    }
    *output++ = '"';

    ZSTR_LEN(buf->s) = output - ZSTR_VAL(buf->s);
}

/* valid as single byte character or leading byte */
#define utf8_lead(c)  ((c) < 0x80 || ((c) >= 0xC2 && (c) <= 0xF4))

// Simplified version of php_next_utf8_char following UTR #36 strategy 2
static unsigned int simdjson_get_next_char(const unsigned char *str, size_t str_len) {
    if (str_len < 1)
        return 1;

    unsigned char c = str[0];
    if (c < 0xc2 || c >= 0xf5) {
        return 1;
    }

    unsigned int expected = (c < 0xe0) ? 2 : ((c < 0xf0) ? 3 : 4);
    for (unsigned int i = 1; i < expected; i++) {
        if (str_len <= i || utf8_lead(str[i])) {
            return i;
        }
    }

    return expected;
}

static void simdjson_escape_substitute_string(smart_str *buf, const char *s, size_t len, bool substitute) {
    const char *end = s + len;

    char* output = simdjson_smart_str_alloc(buf, len + 2);
    *output++ = '"';

    while (s < end) {
        simdutf::result res = simdutf::validate_utf8_with_errors(s, end - s);
        if (res.error == simdutf::error_code::SUCCESS) {
            break;
        }
        // Escape string that is considered valid
        SIDMJSON_ZSTR_ALLOC(res.count * 6 + 4);
        const char* last_char = s + res.count;
        while (s < last_char) {
            char c = *s++;
            if (EXPECTED(simdjson_need_escaping[(uint8_t)c] == 0)) {
                *output++ = c;
            } else {
                output += simdjson_append_escape(output, c);
            }
        }
        if (substitute) {
            // Add replacement char
            memcpy(output, "\xef\xbf\xbd", 3);
            output += 3;
        }
        // Compute how much chars we need to skip
        s += simdjson_get_next_char((unsigned char *)s, end - s);
    }

    SIDMJSON_ZSTR_ALLOC((end - s) * 6 + 4);
    while (s < end) {
        char c = *s++;
        if (EXPECTED(simdjson_need_escaping[(uint8_t)c] == 0)) {
            *output++ = c;
        } else {
            output += simdjson_append_escape(output, c);
        }
    }

    *output++ = '"';

    ZSTR_LEN(buf->s) = output - ZSTR_VAL(buf->s);
}

static zend_result simdjson_escape_string(smart_str *buf, zend_string *str, simdjson_encoder *encoder) {
	size_t len = ZSTR_LEN(str);
    const char *s = ZSTR_VAL(str);

	if (len == 0) {
		simdjson_smart_str_appendl(buf, "\"\"", 2);
		return SUCCESS;
	}

	// Check if string is valid UTF-8 string
	if (!ZSTR_IS_VALID_UTF8(str)) {
	    if (EXPECTED(simdutf::validate_utf8(s, len))) {
	        // Mark string as valid UTF-8
        	GC_ADD_FLAGS(str, IS_STR_VALID_UTF8);
	    } else {
            if (encoder->options & SIMDJSON_INVALID_UTF8_SUBSTITUTE || encoder->options & SIMDJSON_INVALID_UTF8_IGNORE) {
                simdjson_escape_substitute_string(buf, s, len, encoder->options & SIMDJSON_INVALID_UTF8_SUBSTITUTE);
                return SUCCESS;
            }
            encoder->error_code = SIMDJSON_ERROR_UTF8;
            return FAILURE;
		}
    }

#ifdef SIMDJSON_ENCODER_SSE2
    if (len >= SIMDJSON_AVX512_SIZE && simdjson_avx512_supported()) {
        simdjson_escape_long_string_avx512(buf, s, len);
        return SUCCESS;
    }

    if (len >= SIMDJSON_AVX2_SIZE && simdjson_avx2_supported()) {
     	simdjson_escape_long_string_avx2(buf, s, len);
        return SUCCESS;
    }
#endif

#ifdef SIMDJSON_ENCODER_VECTOR8
    if (len >= sizeof(simdjson_vector8)) {
    	simdjson_escape_long_string<simdjson_vector8>(buf, s, len);
        return SUCCESS;
    }
#endif

    simdjson_escape_short_string(buf, s, len);

    return SUCCESS;
}

#define SIMDJSON_HASH_PROTECT_RECURSION(_tmp_ht) \
	do { \
		ZEND_ASSERT(_tmp_ht); \
        GC_TRY_PROTECT_RECURSION(_tmp_ht); \
	} while (0)

#define SIMDJSON_HASH_UNPROTECT_RECURSION(_tmp_ht) \
	do { \
		ZEND_ASSERT(_tmp_ht); \
        GC_TRY_UNPROTECT_RECURSION(_tmp_ht); \
	} while (0)

// Specific implementation for faster encoding packed arrays
static zend_result simdjson_encode_packed_array(smart_str *buf, HashTable *table, simdjson_encoder *encoder) {
  	zval* data;
	zend_refcounted *recursion_rc = (zend_refcounted *)table;

    ZEND_ASSERT(recursion_rc != NULL);

	if (UNEXPECTED(GC_IS_RECURSIVE(recursion_rc))) {
		encoder->error_code = SIMDJSON_ERROR_RECURSION;
		return FAILURE;
	}

	SIMDJSON_HASH_PROTECT_RECURSION(recursion_rc);

	simdjson_smart_str_appendc(buf, '[');
	++encoder->depth;

	ZEND_HASH_PACKED_FOREACH_VAL(table, data) {
		simdjson_pretty_print_nl_ident(buf, encoder);
		if (UNEXPECTED(simdjson_encode_zval(buf, data, encoder) == FAILURE)) {
			SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
        	return FAILURE;
        }
		simdjson_smart_str_appendc(buf, ',');
    } ZEND_HASH_FOREACH_END();

    ZSTR_LEN(buf->s)--; // remove last comma

	SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);

	if (UNEXPECTED(encoder->depth > encoder->max_depth)) {
		encoder->error_code = SIMDJSON_ERROR_DEPTH;
		return FAILURE;
	}
	--encoder->depth;

	simdjson_pretty_print_nl_ident(buf, encoder);
	simdjson_smart_str_appendc(buf, ']');

    return SUCCESS;
}

static zend_result simdjson_encode_mixed_array(smart_str *buf, HashTable *table, simdjson_encoder *encoder) {
	zend_string *key;
	zval *data;
	zend_ulong index;
	zend_refcounted *recursion_rc = (zend_refcounted *)table;

    ZEND_ASSERT(recursion_rc != NULL);

	if (UNEXPECTED(GC_IS_RECURSIVE(recursion_rc))) {
		encoder->error_code = SIMDJSON_ERROR_RECURSION;
		return FAILURE;
	}

	SIMDJSON_HASH_PROTECT_RECURSION(recursion_rc);

	simdjson_smart_str_appendc(buf, '{');
	++encoder->depth;

	ZEND_HASH_FOREACH_KEY_VAL_IND(table, index, key, data) {
		simdjson_pretty_print_nl_ident(buf, encoder);

		if (EXPECTED(key)) {
			if (UNEXPECTED(simdjson_escape_string(buf, key, encoder) == FAILURE)) {
				SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
				return FAILURE;
			}
		} else {
		    simdjson_append_number_index(buf, (zend_long)index);
		}

		simdjson_pretty_print_colon(buf, encoder);

		if (UNEXPECTED(simdjson_encode_zval(buf, data, encoder) == FAILURE)) {
			SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
			return FAILURE;
		}

		simdjson_smart_str_appendc(buf, ',');
	} ZEND_HASH_FOREACH_END();

	ZSTR_LEN(buf->s)--; // remove last comma

	SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);

	if (UNEXPECTED(encoder->depth > encoder->max_depth)) {
		encoder->error_code = SIMDJSON_ERROR_DEPTH;
		return FAILURE;
	}
	--encoder->depth;

    simdjson_pretty_print_nl_ident(buf, encoder);
	simdjson_smart_str_appendc(buf, '}');

	return SUCCESS;
}

static zend_always_inline bool simdjson_is_simple_object(zval *val) {
	return Z_OBJ_P(val)->properties == NULL
		&& Z_OBJ_HT_P(val)->get_properties_for == NULL
		&& Z_OBJ_HT_P(val)->get_properties == zend_std_get_properties
#if PHP_VERSION_ID >= 80400
		&& Z_OBJ_P(val)->ce->num_hooked_props == 0
 		&& !zend_object_is_lazy(Z_OBJ_P(val))
#endif
        ;
}

static zend_result simdjson_encode_simple_object(smart_str *buf, zval *val, simdjson_encoder *encoder) {
	bool remove_comma = false;

	/* Optimized version without rebuilding properties HashTable */
	zend_object *obj = Z_OBJ_P(val);
	zend_class_entry *ce = obj->ce;
	zend_property_info *prop_info;
	zval *prop;

	if (UNEXPECTED(GC_IS_RECURSIVE(obj))) {
		encoder->error_code = SIMDJSON_ERROR_RECURSION;
		return FAILURE;
	}

	SIMDJSON_HASH_PROTECT_RECURSION(obj);

	simdjson_smart_str_appendc(buf, '{');
	++encoder->depth;

	for (int i = 0; i < ce->default_properties_count; i++) {
		prop_info = ce->properties_info_table[i];
		if (!prop_info) {
			continue;
		}
		if (ZSTR_VAL(prop_info->name)[0] == '\0' && ZSTR_LEN(prop_info->name) > 0) {
			/* Skip protected and private members. */
			continue;
		}
		prop = OBJ_PROP(obj, prop_info->offset);
		if (Z_TYPE_P(prop) == IS_UNDEF) {
			continue;
		}

		simdjson_pretty_print_nl_ident(buf, encoder);

		if (simdjson_escape_string(buf, prop_info->name, encoder) == FAILURE) {
			SIMDJSON_HASH_UNPROTECT_RECURSION(obj);
			return FAILURE;
		}

		simdjson_pretty_print_colon(buf, encoder);

		if (simdjson_encode_zval(buf, prop, encoder) == FAILURE) {
			SIMDJSON_HASH_UNPROTECT_RECURSION(obj);
			return FAILURE;
		}
	    simdjson_smart_str_appendc(buf, ',');
	    remove_comma = true;
	}

	SIMDJSON_HASH_UNPROTECT_RECURSION(obj);
	if (encoder->depth > encoder->max_depth) {
		encoder->error_code = SIMDJSON_ERROR_DEPTH;
		return FAILURE;
	}
	--encoder->depth;

    if (remove_comma) {
        ZSTR_LEN(buf->s)--; // remove last comma
        simdjson_pretty_print_nl_ident(buf, encoder);
    }

	simdjson_smart_str_appendc(buf, '}');
	return SUCCESS;
}

// Helper that copies zend_release_properties without checking if ht == NULL
static zend_always_inline void simdjson_release_properties(HashTable *ht) {
    ZEND_ASSERT(ht);
    zend_array_release(ht);
}

static zend_result simdjson_encode_object(smart_str *buf, zval *val, simdjson_encoder *encoder) {
    bool remove_comma = false;
    HashTable *myht;
    zend_refcounted *recursion_rc;

    ZEND_ASSERT(Z_TYPE_P(val) == IS_OBJECT);
    zend_object *obj = Z_OBJ_P(val);
#if PHP_VERSION_ID >= 80400
    /* Holds a hooked property's return value and lives entirely inside the
     * IS_PTR branch below, so plain properties never touch it: keeping
     * zval_ptr_dtor() out of the shared loop tail removes an out-of-line
     * call per property. */
    zval tmp;
#endif
    myht = zend_get_properties_for(val, ZEND_PROP_PURPOSE_JSON);

#if PHP_VERSION_ID >= 80400
    if (obj->ce->num_hooked_props == 0) {
        recursion_rc = (zend_refcounted *)myht;
    } else {
        /* Protecting the object itself is fine here because myht is temporary and can't be
         * referenced from a different place in the object graph. */
        recursion_rc = (zend_refcounted *)obj;
    }
#else
    recursion_rc = (zend_refcounted *)myht;
#endif

    if (UNEXPECTED(GC_IS_RECURSIVE(recursion_rc))) {
        encoder->error_code = SIMDJSON_ERROR_RECURSION;
        simdjson_release_properties(myht);
        return FAILURE;
    }

    SIMDJSON_HASH_PROTECT_RECURSION(recursion_rc);

    simdjson_smart_str_appendc(buf, '{');

    ++encoder->depth;

    zend_string *key;
    zval *data;
    zend_ulong index;

    ZEND_HASH_FOREACH_KEY_VAL_IND(myht, index, key, data) {
        if (key) {
            if (ZSTR_VAL(key)[0] == '\0' && ZSTR_LEN(key) > 0) {
                /* Skip protected and private members. */
                continue;
            }

#if PHP_VERSION_ID >= 80400
            /* data is IS_PTR for properties with hooks. */
            if (UNEXPECTED(Z_TYPE_P(data) == IS_PTR)) {
                zend_property_info *prop_info = (zend_property_info*)Z_PTR_P(data);
                if ((prop_info->flags & ZEND_ACC_VIRTUAL) && !prop_info->hooks[ZEND_PROPERTY_HOOK_GET]) {
                    continue;
                }
                ZVAL_UNDEF(&tmp);
                data = zend_read_property_ex(prop_info->ce, Z_OBJ_P(val), prop_info->name, /* silent */ true, &tmp);
                if (EG(exception)) {
                    SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
                    simdjson_release_properties(myht);
                    zval_ptr_dtor(&tmp);
                    return FAILURE;
                }
                /* Encode and release tmp here (a no-op when the read left it
                 * undef, e.g. a backed property read through its slot); cleanup
                 * order matches the shared tail. */
                simdjson_pretty_print_nl_ident(buf, encoder);
                if (simdjson_escape_string(buf, key, encoder) == FAILURE) {
                    SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
                    simdjson_release_properties(myht);
                    zval_ptr_dtor(&tmp);
                    return FAILURE;
                }
                simdjson_pretty_print_colon(buf, encoder);
                zend_result ret = simdjson_encode_zval(buf, data, encoder);
                if (UNEXPECTED(ret == FAILURE)) {
                    SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
                    simdjson_release_properties(myht);
                    zval_ptr_dtor(&tmp);
                    return FAILURE;
                }
                zval_ptr_dtor(&tmp);
                simdjson_smart_str_appendc(buf, ',');
                remove_comma = true;
                continue;
            }
#endif

            simdjson_pretty_print_nl_ident(buf, encoder);

            if (simdjson_escape_string(buf, key, encoder) == FAILURE) {
                SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
                simdjson_release_properties(myht);
                return FAILURE;
            }
        } else {
            simdjson_pretty_print_nl_ident(buf, encoder);
            simdjson_append_number_index(buf, (zend_long)index);
        }

        simdjson_pretty_print_colon(buf, encoder);

        if (simdjson_encode_zval(buf, data, encoder) == FAILURE) {
            SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);
            simdjson_release_properties(myht);
            return FAILURE;
        }
        simdjson_smart_str_appendc(buf, ',');
        remove_comma = true;
    } ZEND_HASH_FOREACH_END();

    SIMDJSON_HASH_UNPROTECT_RECURSION(recursion_rc);

    if (encoder->depth > encoder->max_depth) {
        encoder->error_code = SIMDJSON_ERROR_DEPTH;
        simdjson_release_properties(myht);
        return FAILURE;
    }
    --encoder->depth;

    if (remove_comma) {
        ZSTR_LEN(buf->s)--; // remove last comma
        simdjson_pretty_print_nl_ident(buf, encoder);
    }

    simdjson_smart_str_appendc(buf, '}');

    simdjson_release_properties(myht);
    return SUCCESS;
}

// Check if array is packed and can be encoded by simdjson_encode_packed_array method
static zend_always_inline bool simdjson_array_is_packed(HashTable *array) {
    zend_ulong expected_idx = 0;
	zend_ulong num_idx;

    if (HT_IS_PACKED(array)) {
        if (HT_IS_WITHOUT_HOLES(array)) {
            return true;
        }
        /* Check if the list could theoretically be repacked */
#if PHP_VERSION_ID >= 80200
        ZEND_HASH_PACKED_FOREACH_KEY(array, num_idx) {
            if (num_idx != expected_idx++) {
                return false;
            }
        } ZEND_HASH_FOREACH_END();
#else
        zend_string* str_idx;
        ZEND_HASH_FOREACH_KEY(array, num_idx, str_idx) {
            if (str_idx != NULL || num_idx != expected_idx++) {
                return false;
            }
        } ZEND_HASH_FOREACH_END();
#endif

        return true;
    }
    return false;
}

static zend_result simdjson_encode_array_or_object(smart_str *buf, zval *val, simdjson_encoder *encoder) {
	if (UNEXPECTED(simdjson_check_stack_limit())) {
		encoder->error_code = SIMDJSON_ERROR_DEPTH;
		return FAILURE;
	}

	if (Z_TYPE_P(val) == IS_ARRAY) {
		HashTable *myht = Z_ARRVAL_P(val);
        // Array is empty
		if (zend_hash_num_elements(myht) == 0) {
			simdjson_smart_str_appendl(buf, "[]", 2);
			return SUCCESS;
		}
        if (simdjson_array_is_packed(myht)) {
        	return simdjson_encode_packed_array(buf, myht, encoder);
        } else {
        	return simdjson_encode_mixed_array(buf, myht, encoder);
        }
	}

    if (simdjson_is_simple_object(val)) {
		return simdjson_encode_simple_object(buf, val, encoder);
	}

	return simdjson_encode_object(buf, val, encoder);
}

static void simdjson_encode_base64_object(smart_str *buf, const zval *val) {
    const zend_string *binary_string = Z_STR_P(OBJ_PROP_NUM(Z_OBJ_P(val), 0));
    bool base64_url = Z_TYPE_INFO_P(OBJ_PROP_NUM(Z_OBJ_P(val), 1)) == IS_TRUE;
    auto options = base64_url ? simdutf::base64_url : simdutf::base64_default;

    // As we are sure that base64 encoded string is always valid UTF-8 and do not contain any char that need to be
    // escaped, so we can skip all checks and just directly copy encoded string to output buffer
    size_t encoded_length = simdutf::base64_length_from_binary(ZSTR_LEN(binary_string), options);
    char* output = simdjson_smart_str_extend(buf, encoded_length + 2);
    *output++ = '"';
    simdutf::binary_to_base64(ZSTR_VAL(binary_string), ZSTR_LEN(binary_string), output, options);
    output += encoded_length;
    *output = '"';
}

#if PHP_VERSION_ID >= 80300
static zend_result simdjson_encode_spl_fixedarray(smart_str *buf, const zval *val, simdjson_encoder *encoder) {
    struct simdjson_spl_fixedarray {
        zend_long size;
        zval *elements;
        zend_long cached_resize;
    };

    struct simdjson_spl_fixedarray_object {
        simdjson_spl_fixedarray array;
        zend_function          *fptr_count;
        zend_object             std;
    };

    if (UNEXPECTED(simdjson_check_stack_limit())) {
        encoder->error_code = SIMDJSON_ERROR_DEPTH;
        return FAILURE;
    }

    zend_object *obj = Z_OBJ_P(val);
    simdjson_spl_fixedarray_object *intern = ZEND_CONTAINER_OF(obj, simdjson_spl_fixedarray_object, std);

    if (intern->array.elements == NULL) {
        ZEND_ASSERT(intern->array.size == 0);
        simdjson_smart_str_appendl(buf, "[]", 2);
        return SUCCESS;
    }

    ZEND_ASSERT(intern->array.size > 0);

    if (UNEXPECTED(GC_IS_RECURSIVE(obj))) {
        encoder->error_code = SIMDJSON_ERROR_RECURSION;
        return FAILURE;
    }

    SIMDJSON_HASH_PROTECT_RECURSION(obj);

    simdjson_smart_str_appendc(buf, '[');
    ++encoder->depth;

    for (zend_long i = 0; i < intern->array.size; i++) {
        simdjson_pretty_print_nl_ident(buf, encoder);
        zval *current = &intern->array.elements[i];
        if (UNEXPECTED(simdjson_encode_zval(buf, current, encoder) == FAILURE)) {
            SIMDJSON_HASH_UNPROTECT_RECURSION(obj);
            return FAILURE;
        }
        simdjson_smart_str_appendc(buf, ',');
    }

    SIMDJSON_HASH_UNPROTECT_RECURSION(obj);

    ZSTR_LEN(buf->s)--; // remove last comma

    if (UNEXPECTED(encoder->depth > encoder->max_depth)) {
        encoder->error_code = SIMDJSON_ERROR_DEPTH;
        return FAILURE;
    }
    --encoder->depth;

    simdjson_pretty_print_nl_ident(buf, encoder);
    simdjson_smart_str_appendc(buf, ']');

    return SUCCESS;
}
#endif

static zend_result simdjson_encode_serializable_object(smart_str *buf, zval *val, simdjson_encoder *encoder) {
	zend_class_entry *ce = Z_OBJCE_P(val);
	zend_object *obj = Z_OBJ_P(val);
	zval retval;
	zend_result return_code;

#if PHP_VERSION_ID >= 80300
	uint32_t *guard = zend_get_recursion_guard(obj);
	ZEND_ASSERT(guard != NULL);

	if (UNEXPECTED(ZEND_GUARD_IS_RECURSIVE(guard, JSON))) {
		encoder->error_code = SIMDJSON_ERROR_RECURSION;
		return FAILURE;
	}

	ZEND_GUARD_PROTECT_RECURSION(guard, JSON);
#else
	HashTable* myht = Z_OBJPROP_P(val);

	if (UNEXPECTED(GC_IS_RECURSIVE(myht))) {
		encoder->error_code = SIMDJSON_ERROR_RECURSION;
		return FAILURE;
	}

	SIMDJSON_HASH_PROTECT_RECURSION(myht);
#endif

    /* jsonSerialize() may drop the last reference to the object, e.g. by
     * nulling a reference that aliases the encoded array slot; keep it alive
     * so the recursion guard and the identity check below stay valid. */
    GC_ADDREF(obj);

    zend_function *json_serialize_method = (zend_function*)zend_hash_find_ex_ptr(&ce->function_table, simdjson_json_serialize, 1);
    ZEND_ASSERT(json_serialize_method != NULL && "This should be guaranteed prior to calling this function");
    zend_call_known_instance_method_with_0_params(json_serialize_method, obj, &retval);
    /* An exception has occurred */
    if (Z_TYPE(retval) == IS_UNDEF) {
#if PHP_VERSION_ID >= 80300
		ZEND_GUARD_UNPROTECT_RECURSION(guard, JSON);
#else
		SIMDJSON_HASH_UNPROTECT_RECURSION(myht);
#endif
        OBJ_RELEASE(obj);
		return FAILURE;
	}

    if (Z_TYPE(retval) == IS_OBJECT && Z_OBJ(retval) == obj) {
		/* Handle the case where jsonSerialize does: return $this; by going straight to encode array */
#if PHP_VERSION_ID >= 80300
		ZEND_GUARD_UNPROTECT_RECURSION(guard, JSON);
#else
		SIMDJSON_HASH_UNPROTECT_RECURSION(myht);
#endif
		return_code = simdjson_encode_array_or_object(buf, &retval, encoder);
	} else {
		/* All other types, encode as normal */
		return_code = simdjson_encode_zval(buf, &retval, encoder);
#if PHP_VERSION_ID >= 80300
		ZEND_GUARD_UNPROTECT_RECURSION(guard, JSON);
#else
		SIMDJSON_HASH_UNPROTECT_RECURSION(myht);
#endif
	}

	zval_ptr_dtor(&retval);
    OBJ_RELEASE(obj);

	return return_code;
}

#if PHP_VERSION_ID >= 80100
// Copy of zend_enum_fetch_case_value
static zend_always_inline zval *simdjson_zend_enum_fetch_case_value(zend_object *zobj) {
	ZEND_ASSERT(zobj->ce->ce_flags & ZEND_ACC_ENUM);
	ZEND_ASSERT(zobj->ce->enum_backing_type != IS_UNDEF);
	return OBJ_PROP_NUM(zobj, 1);
}

static zend_result simdjson_encode_serializable_enum(smart_str *buf, zval *val, simdjson_encoder *encoder) {
	const zend_class_entry *ce = Z_OBJCE_P(val);
	if (ce->enum_backing_type == IS_UNDEF) {
		encoder->error_code = SIMDJSON_ERROR_NON_BACKED_ENUM;
		return FAILURE;
	}

	zval *value_zv = simdjson_zend_enum_fetch_case_value(Z_OBJ_P(val));
	return simdjson_encode_zval(buf, value_zv, encoder);
}
#endif

zend_result simdjson_encode_zval(smart_str *buf, zval *val, simdjson_encoder *encoder) {
    // For simdjson_encode_to_stream method, write data to stream if buffer is larger than 64 kilobytes
    if (UNEXPECTED(encoder->stream != NULL && ZSTR_LEN(buf->s) >= 64 * 1024)) {
    	if (simdjson_encode_write_stream(buf, encoder) == FAILURE) {
          	return FAILURE;
    	}
    }

again:
	switch (Z_TYPE_P(val))
	{
		case IS_NULL:
			simdjson_smart_str_appendl(buf, "null", 4);
			break;

		case IS_TRUE:
			simdjson_smart_str_appendl(buf, "true", 4);
			break;
		case IS_FALSE:
			simdjson_smart_str_appendl(buf, "false", 5);
			break;

		case IS_LONG:
			simdjson_append_long(buf, Z_LVAL_P(val));
			break;

		case IS_DOUBLE:
			if (EXPECTED(zend_finite(Z_DVAL_P(val)))) {
				simdjson_append_double(buf, Z_DVAL_P(val));
			} else {
				encoder->error_code = SIMDJSON_ERROR_INF_OR_NAN;
                return FAILURE;
			}
			break;

		case IS_STRING:
			return simdjson_escape_string(buf, Z_STR_P(val), encoder);

		case IS_OBJECT: {
			zend_class_entry *ce = Z_OBJCE_P(val);
			if (ce == simdjson_base64_encode_ce) {
                simdjson_encode_base64_object(buf, val);
                return SUCCESS;
            }
#if PHP_VERSION_ID >= 80300
	        if (ce == spl_ce_SplFixedArray) {
	            return simdjson_encode_spl_fixedarray(buf, val, encoder);
	        }
#endif
			/* instanceof_function_slow() is an out-of-line Zend call; for an
			 * interface target it only scans the instance's own interfaces array
			 * (inherited interfaces are copied there at class linking), so a
			 * class with no interfaces can never match JsonSerializable. */
			if (ce->num_interfaces != 0
				&& instanceof_function_slow(ce, php_json_serializable_ce)) {
				return simdjson_encode_serializable_object(buf, val, encoder);
			}
#if PHP_VERSION_ID >= 80100
			if (ce->ce_flags & ZEND_ACC_ENUM) {
				return simdjson_encode_serializable_enum(buf, val, encoder);
			}
#endif
			/* fallthrough -- Non-serializable object */
			ZEND_FALLTHROUGH;
		}
		case IS_ARRAY: {
			/* Avoid modifications (and potential freeing) of the array through a reference when a
			 * jsonSerialize() method is invoked. */
			zval zv;
			zend_result res;
			ZVAL_COPY(&zv, val);
			res = simdjson_encode_array_or_object(buf, &zv, encoder);
			zval_ptr_dtor_nogc(&zv);
			return res;
		}

		case IS_REFERENCE:
			val = Z_REFVAL_P(val);
			goto again;

		default:
			encoder->error_code = SIMDJSON_ERROR_UNSUPPORTED_TYPE;
			return FAILURE;
	}

	return SUCCESS;
}

zend_result simdjson_encode_write_stream(smart_str *buf, simdjson_encoder* encoder) {
	ssize_t numbytes = php_stream_write(encoder->stream, ZSTR_VAL(buf->s), ZSTR_LEN(buf->s));
	if (UNEXPECTED(numbytes < 0)) {
		encoder->error_code = SIMDJSON_ERROR_STREAM_WRITE;
		return FAILURE;
	}
	if (UNEXPECTED(numbytes != ZSTR_LEN(buf->s))) {
		php_error_docref(NULL, E_WARNING, "Only %zd of %zd bytes written, possibly out of free disk space", numbytes, ZSTR_LEN(buf->s));
		encoder->error_code = SIMDJSON_ERROR_STREAM_WRITE;
		return FAILURE;
    }
	ZSTR_LEN(buf->s) = 0; // cleanup buffer
    return SUCCESS;
}

const char* simdjson_encode_implementation() {
#ifdef SIMDJSON_ENCODER_SSE2
    if (simdjson_avx512_supported()) {
        return "AVX512";
    } else if (simdjson_avx2_supported()) {
        return "AVX2";
    } else {
        return "SSE2";
    }
#elif defined(SIMDJSON_ENCODER_VECTOR8)
    return "ARM64 NEON";
#else
    return "Generic";
#endif
}
