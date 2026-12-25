/*
  +----------------------------------------------------------------------+
  | simdjson_php                                                         |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  +----------------------------------------------------------------------+
  | Author: Jinxi Wang  <1054636713@qq.com>                              |
  | Author: Jakub Onderka <jakub.onderka@qmail.com>                      |
  +----------------------------------------------------------------------+
*/


extern "C" {
#include <ext/spl/spl_exceptions.h>
#include <Zend/zend_exceptions.h>
#include "php.h"
#include "php_simdjson.h"
}

#include "simdjson.h"
#include "simdjson_decoder_defs.h"
#include "simdjson_compatibility.h"

#define SIMDJSON_PHP_TRY(EXPR) { auto _err = (EXPR); if (UNEXPECTED(_err)) { return _err; } }
#define SIMDJSON_PHP_CHECK_ERROR(EXPR) { auto _err = (EXPR).error(); if (UNEXPECTED(_err)) { return _err; } }
#define SIMDJSON_PHP_VALUE(EXPR) ({ auto _res = EXPR; auto _err = _res.error(); if (UNEXPECTED(_err)) { return _err; } _res.value_unsafe(); })

#define SIMDJSON_DEPTH_CHECK_THRESHOLD 100000

PHP_SIMDJSON_API const char* php_simdjson_error_msg(simdjson_php_error_code error) {
    switch (error) {
        case SIMDJSON_PHP_ERR_KEY_COUNT_NOT_COUNTABLE:
            return "JSON pointer refers to a value that cannot be counted";
        case SIMDJSON_PHP_ERR_INVALID_PHP_PROPERTY:
            return "Invalid property name";
        case simdjson::TAPE_ERROR:
            // simdjson error message for tape error contains unnecessary information and sometimes changes between releases
            // so in that case we return our own error message
            return "The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.";
        default:
            const char *error_message = simdjson::error_message((simdjson::error_code) error);
            // Remove error code name from message
            char* colon = strchr((char*)error_message, ':');
            if (colon == NULL) {
                return error_message;
            }
            return colon + 2;
    }
}

PHP_SIMDJSON_API void php_simdjson_throw_jsonexception(simdjson_php_error_code error) {
    zend_throw_exception(simdjson_decoder_exception_ce, php_simdjson_error_msg(error), (zend_long) error);
}

static inline simdjson::simdjson_result<simdjson::dom::element>
get_key_with_optional_prefix(simdjson::dom::element &doc, std::string_view json_pointer) {
    /* https://www.rfc-editor.org/rfc/rfc6901.html */
    /* TODO: Deprecate in a subsequent minor release and remove in a major release to comply with the standard. */
    auto std_pointer = ((!json_pointer.empty() && json_pointer[0] != '/') ? "/" : "") + std::string(json_pointer.begin(), json_pointer.end());
    return doc.at_pointer(std_pointer);
}

static inline simdjson::simdjson_result<simdjson::ondemand::value>
get_key_with_optional_prefix_ondemand(simdjson::ondemand::document &doc, std::string_view json_pointer) {
    /* https://www.rfc-editor.org/rfc/rfc6901.html */
    /* TODO: Deprecate in a subsequent minor release and remove in a major release to comply with the standard. */
    auto std_pointer = ((!json_pointer.empty() && json_pointer[0] != '/') ? "/" : "") + std::string(json_pointer.begin(), json_pointer.end());
    return doc.at_pointer(std_pointer);
}

/** Integers that do not fit into 64 bits are valid JSON, they are decoded to double */
static zend_always_inline simdjson::error_code simdjson_number_error(simdjson::error_code error) {
    return error == simdjson::BIGINT_ERROR ? simdjson::SUCCESS : error;
}

// Initialize stdClass object and return pointer to properties HashTable
static zend_always_inline HashTable* simdjson_init_object(zval *zv, uint32_t size) {
#if PHP_VERSION_ID >= 80300
    ZEND_ASSERT(zend_standard_class_def->default_properties_count == 0);

    // Allocate stdClass object
    ssize_t properties_size = (ssize_t)zend_object_properties_size(zend_standard_class_def);
    ZEND_ASSERT(properties_size == -16);
    zend_object *object = (zend_object*)emalloc(sizeof(zend_object) + properties_size);

    // Initialize object
    zend_object_std_init(object, zend_standard_class_def);

    // Initialize properties HashTable to expected size. An empty object keeps
    // properties == NULL, exactly like "new stdClass", so both allocations are skipped.
    if (EXPECTED(size > 0)) {
        object->properties = zend_new_array(size);
        zend_hash_real_init_mixed(object->properties);
    }
    ZVAL_OBJ(zv, object);
    return object->properties;
#else
    object_init(zv);
    if (UNEXPECTED(size == 0)) {
        return NULL;
    }
    return zend_std_get_properties(Z_OBJ_P(zv));
#endif
}

/** Init packed array with expected size */
static zend_always_inline HashTable* simdjson_init_packed_array(zval *zv, uint32_t size) {
    HashTable *ht;
    void *data;

    ht = zend_new_array(size);

#if PHP_VERSION_ID >= 80200
    // Can be replaced with zend_hash_real_init_packed, but this removes some unnecessary checks
    if (EXPECTED(ht->nTableSize == HT_MIN_SIZE)) {
        /* Use specialized API with constant allocation amount for a particularly common case. */
        data = emalloc(HT_PACKED_SIZE_EX(HT_MIN_SIZE, HT_MIN_MASK));
    } else {
        data = emalloc(HT_PACKED_SIZE_EX(ht->nTableSize, HT_MIN_MASK));
    }
    HT_SET_DATA_ADDR(ht, data);
    ht->u.v.flags = HASH_FLAG_PACKED | HASH_FLAG_STATIC_KEYS;
    HT_HASH_RESET_PACKED(ht);
#else
    zend_hash_real_init_packed(ht);
#endif

    ZVAL_ARR(zv, ht);

    return ht;
}

/** Initialize mixed array with exact size (in PHP terminology mixed array is hash) */
static zend_always_inline HashTable* simdjson_init_mixed_array(zval *zv, uint32_t size) {
    HashTable *ht;

    ht = zend_new_array(size);
#if PHP_VERSION_ID >= 80200
    // zend_hash_real_init_mixed without unnecessary checks
    void *data;
    uint32_t nSize = ht->nTableSize;

    ZEND_ASSERT(HT_SIZE_TO_MASK(nSize));

    data = emalloc(HT_SIZE_EX(nSize, HT_SIZE_TO_MASK(nSize)));
    ht->nTableMask = HT_SIZE_TO_MASK(nSize);
    HT_SET_DATA_ADDR(ht, data);
    HT_FLAGS(ht) = HASH_FLAG_STATIC_KEYS;
    HT_HASH_RESET(ht);
#endif
    ZVAL_ARR(zv, ht);
    return ht;
}

// Check if it is necessary to reallocate string to buffer
bool simdjson_realloc_needed(const zend_string *str) {
    // it is not possible to check allocated size for persistent or permanent string
    bool is_persistent_or_permanent = GC_FLAGS(str) & (IS_STR_PERSISTENT | IS_STR_PERMANENT);
    if (UNEXPECTED(is_persistent_or_permanent)) {
        return true;
    }

    if (UNEXPECTED(!is_zend_mm())) {
        return true;
    }

    size_t struct_addr = (size_t)str;
    // Get whole struct size with headers (we can consider null string termination as part of padding)
    size_t struct_size = _ZSTR_HEADER_SIZE + ZSTR_LEN(str);
    // Get start position of chunk that stores zend_string
    size_t chunk_start = struct_addr & ~(ZEND_MM_CHUNK_SIZE - 1);
    size_t string_end = struct_addr + struct_size;
    // Check if chunk has still space for padding after string end
    return string_end + simdjson::SIMDJSON_PADDING > chunk_start + (struct_size / ZEND_MM_CHUNK_SIZE + 1) * ZEND_MM_CHUNK_SIZE;
}

static simdjson::padded_string_view simdjson_padded_string_view(const zend_string *json, simdjson::padded_string &jsonbuffer) {
    if (UNEXPECTED(simdjson_realloc_needed(json))) {
        jsonbuffer = simdjson::padded_string(ZSTR_VAL(json), ZSTR_LEN(json));
        return jsonbuffer;
    } else {
        return simdjson::padded_string_view(ZSTR_VAL(json), ZSTR_LEN(json), ZSTR_LEN(json) + simdjson::SIMDJSON_PADDING);
    }
}

/** Decoded string from JSON must be always UTF-8 valid, so we can provide proper flag to zend_string */
static zend_always_inline zend_string* simdjson_string_init(const char* buf, size_t len) {
    zend_string *str = zend_string_init(buf, len, 0);
    GC_ADD_FLAGS(str, IS_STR_VALID_UTF8);
    return str;
}

static simdjson::error_code
build_parsed_json_cust(simdjson_php_parser* parser, simdjson::dom::element &doc, const char *buf, size_t len, bool realloc_if_needed,
                       size_t depth = simdjson::DEFAULT_MAX_DEPTH) {
    if (UNEXPECTED(depth > SIMDJSON_DEPTH_CHECK_THRESHOLD) && depth > len && depth > parser->parser.max_depth()) {
        /*
         * Choose the depth in a way that both avoids frequent reallocations
         * and avoids excessive amounts of wasted memory beyond multiples of the largest string ever decoded.
         *
         * If the depth is already sufficient to parse a string of length `len`,
         * then use the parser's previous depth.
         *
         * Precondition: depth > len
         * Postcondition: depth <= original_depth && depth > len
         */
        if (len < SIMDJSON_DEPTH_CHECK_THRESHOLD) {
            depth = SIMDJSON_DEPTH_CHECK_THRESHOLD;
        } else if (depth > len * 2) {
            // In callers, simdjson_validate_depth ensures depth <= SIMDJSON_MAX_DEPTH (which is <= SIZE_MAX/8),
            // so len * 2 is even smaller than the previous depth and won't overflow.
            depth = len * 2;
        }
    }

    if (depth != parser->parser.max_depth()) {
        SIMDJSON_PHP_TRY(parser->parser.allocate(len, depth));
    }

    SIMDJSON_PHP_TRY(parser->parser.parse(buf, len, realloc_if_needed).get(doc));

    return simdjson::SUCCESS;
}

static zend_always_inline void simdjson_set_zval_to_string(zval *v, const char *buf, size_t len) {
    if (UNEXPECTED(len <= 1)) {
        /*
        A note on performance benefits of the use of interned strings here and elsewhere:

        - PHP doesn't need to allocate a temporary string and initialize it
        - PHP doesn't need to free the temporary string
        - PHP doesn't need to compute the hash of the temporary string
        - Memory usage is reduced because the string representation is reused
        - String comparisons are faster when the strings are the exact same pointer.
        - CPU caches may already have this interned string
        - If all array keys are interned strings, then php can skip the step of
          freeing array keys when garbage collecting the array.
         */
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)buf[0]) : ZSTR_EMPTY_ALLOC();
        ZVAL_INTERNED_STR(v, key);
        return;
    }
    zend_string *input = simdjson_string_init(buf, len);
    ZVAL_NEW_STR(v, input);
}

#if PHP_VERSION_ID >= 80200
// Copy of PHP method zend_hash_str_find_bucket that is not exported without checking if p->key is not null
static zend_always_inline Bucket *simdjson_hash_str_find_bucket(const HashTable *ht, const char *str, size_t len, zend_ulong h) {
	uint32_t nIndex;
	uint32_t idx;
	Bucket *p, *arData;

	arData = ht->arData;
	nIndex = h | ht->nTableMask;
	idx = HT_HASH_EX(arData, nIndex);
	while (idx != HT_INVALID_IDX) {
		ZEND_ASSERT(idx < HT_IDX_TO_HASH(ht->nTableSize));
		p = HT_HASH_TO_BUCKET_EX(arData, idx);
		if (p->h == h && p->key != NULL && zend_string_equals_cstr(p->key, str, len)) {
			return p;
		}
		idx = Z_NEXT(p->val);
	}
	return NULL;
}

static void simdjson_dedup_cache_release(simdjson_php_parser *parser) {
    for (uint32_t i = 0; i < SIMDJSON_DEDUP_CACHE_SIZE; i++) {
        zend_string *key = parser->dedup_cache[i].key;
        if (key != NULL) {
            ZEND_ASSERT(!ZSTR_IS_INTERNED(key));
            ZEND_ASSERT(!(GC_FLAGS(key) & IS_STR_PERSISTENT));
            if (GC_DELREF(key) == 0) {
                efree(key);
            }
            parser->dedup_cache[i].key = NULL;
        }
    }
    parser->dedup_used = 0;
}

/**
 * Comparison of a dedup candidate against the key bytes, replacing a variable-length
 * memcmp() call for the dominant short-key case. Deduplicated keys are capped at
 * SIMDJSON_MAX_DEDUP_LENGTH bytes, so lengths up to 16 bytes are decided with two
 * overlapping word loads and the remainder with a small word loop. Overlapping loads
 * never read outside [p, p + len): both operands provide at least len readable bytes
 * (zend_string content is NUL-terminated right after len bytes), and dedup keys are
 * always at least 2 bytes long (shorter keys take the interned string path before
 * deduplication).
 */
static zend_always_inline uint64_t simdjson_load64(const char *p) {
    uint64_t v;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static zend_always_inline uint32_t simdjson_load32(const char *p) {
    uint32_t v;
    __builtin_memcpy(&v, p, sizeof(v));
    return v;
}

static zend_always_inline bool simdjson_dedup_key_equals(const zend_string *key, const char *str, size_t len) {
    const char *k = ZSTR_VAL(key);
    if (UNEXPECTED(ZSTR_LEN(key) != len)) {
        return false;
    }
    if (EXPECTED(len <= 3)) { // 2 or 3 bytes (len <= 1 never reaches dedup)
        return k[0] == str[0] && k[len >> 1] == str[len >> 1] && k[len - 1] == str[len - 1];
    }
    if (EXPECTED(len <= 8)) {
        return simdjson_load32(k) == simdjson_load32(str)
            && simdjson_load32(k + len - 4) == simdjson_load32(str + len - 4);
    }
    if (EXPECTED(len <= 16)) {
        return simdjson_load64(k) == simdjson_load64(str)
            && simdjson_load64(k + len - 8) == simdjson_load64(str + len - 8);
    }
    for (size_t i = 0; i + 8 < len; i += 8) {
        if (simdjson_load64(k + i) != simdjson_load64(str + i)) {
            return false;
        }
    }
    return simdjson_load64(k + len - 8) == simdjson_load64(str + len - 8);
}

/*
 * Usually in JSON, keys repeat multiple times in one document, so doesn't make sense to allocated them again and again
 * This method check if key was already used in same JSON document and returns a reference or allocate new string if
 * is unique
 */
static zend_always_inline zend_string* simdjson_dedup_key(simdjson_php_parser *parser, const char *str, size_t len, zend_ulong h) {
    zend_string *key;
    uint32_t idx;

    // Maximum string length that we deduplicate is 64 bytes
    if (UNEXPECTED(len > SIMDJSON_MAX_DEDUP_LENGTH)) {
        goto init_new_string;
    }

    // Probe even when the cache is full, so that keys already in the cache keep
    // sharing one string. With at most SIMDJSON_DEDUP_STRING_COUNT entries in
    // SIMDJSON_DEDUP_CACHE_SIZE slots there is always an empty slot to stop at.
    idx = (uint32_t) h & (SIMDJSON_DEDUP_CACHE_SIZE - 1);
    while (EXPECTED((key = parser->dedup_cache[idx].key) != NULL)) {
        if (parser->dedup_cache[idx].h == h && simdjson_dedup_key_equals(key, str, len)) { // Key already exists, reuse
            GC_ADDREF(key); // raise reference counter by one
            return key;
        }
        idx = (idx + 1) & (SIMDJSON_DEDUP_CACHE_SIZE - 1);
    }

    if (UNEXPECTED(parser->dedup_used >= SIMDJSON_DEDUP_STRING_COUNT)) { // cache is full, new unique keys are not cached
init_new_string:
        key = simdjson_string_init(str, len); // always return new string if cache is full
        ZSTR_H(key) = h; // set hash to zend_string
        return key;
    }

    key = simdjson_string_init(str, len); // initialize new string for key
    GC_SET_REFCOUNT(key, 2); // one reference for cache, one for caller
    ZSTR_H(key) = h;
    parser->dedup_cache[idx].h = h;
    parser->dedup_cache[idx].key = key;
    parser->dedup_used++;
    return key;
}

/**
 * Optimised variant _zend_hash_str_add_or_update_i that removes a lof of redundant checks that are not necessary
 * when adding new item to initialized known hash array that is already allocated to required size
 * Requirements:
 *  - initialized array as zend_hash_real_init_mixed
 *  - exact size must be known in advance
 */
static zend_always_inline void simdjson_hash_str_add_or_update(HashTable *ht, const char *str, size_t len, zval *pData, simdjson_php_parser *parser) {
    uint32_t nIndex;
    uint32_t idx;
    Bucket *p;
    zend_ulong h;

    // Check if array is initialized with proper flags and size
    // Note: These assertions are automatically removed in production builds
    ZEND_ASSERT(!(HT_FLAGS(ht) & HASH_FLAG_UNINITIALIZED)); // make sure that hashtable was initialized
    ZEND_ASSERT(!(HT_FLAGS(ht) & HASH_FLAG_PACKED)); // make sure that hashtable is not packed
    ZEND_ASSERT(ht->nNumUsed < ht->nTableSize); // make sure that we still have space for new elements
    ZEND_ASSERT(ht->pDestructor == ZVAL_PTR_DTOR); // make sure that destructor is defined and set to zval_ptr_dtor

    // Compute key hash
    h = zend_inline_hash_func(str, len);

    p = simdjson_hash_str_find_bucket(ht, str, len, h);
    if (UNEXPECTED(p)) { // Key already exists, replace value
        zval *data;
        ZEND_ASSERT(&p->val != pData);
        data = &p->val;
        zval_ptr_dtor(data); // directly call zval_ptr_dtor method
        ZVAL_COPY_VALUE(data, pData);
    } else {
        idx = ht->nNumUsed++;
        ht->nNumOfElements++;
        p = ht->arData + idx;
        p->key = simdjson_dedup_key(parser, str, len, h); // initialize new string for key
        p->h = h;
        HT_FLAGS(ht) &= ~HASH_FLAG_STATIC_KEYS;
        ZVAL_COPY_VALUE(&p->val, pData);
        nIndex = h | ht->nTableMask;
        Z_NEXT(p->val) = HT_HASH(ht, nIndex);
        HT_HASH(ht, nIndex) = HT_IDX_TO_HASH(idx);
	}
}
#endif // PHP_VERSION_ID >= 80200

static zend_always_inline void simdjson_add_key_to_symtable(HashTable *ht, const char *buf, size_t len, zval *value, simdjson_php_parser *parser) {
#if PHP_VERSION_ID >= 80200
    zend_ulong idx;
    if (UNEXPECTED(ZEND_HANDLE_NUMERIC_STR(buf, len, idx))) {
        // if index is inter in string format, use integer as index
        zend_hash_index_update(ht, idx, value);
    } else if (UNEXPECTED(len <= 1)) {
        // Use interned string
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)buf[0]) : ZSTR_EMPTY_ALLOC();
        zend_hash_update(ht, key, value);
    } else {
        simdjson_hash_str_add_or_update(ht, buf, len, value, parser);
    }
#else
    if (len <= 1) {
        /* Look up the interned string (i.e. not reference counted) */
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)buf[0]) : ZSTR_EMPTY_ALLOC();
        /* Add the key or update the existing value of the key. */
        zend_symtable_update(ht, key, value);
        /* zend_string_release_ex is a no-op for interned strings */
        return;
    }
    zend_string *key = simdjson_string_init(buf, len);
    zend_symtable_update(ht, key, value);
    /* Release the reference counted key */
    zend_string_release_ex(key, 0);
#endif // PHP_VERSION_ID >= 80200
}

/**
  * Optimized function for adding keys to objects with built-in memory management.
  * - Uses interned strings for keys <= 1 byte to reduce memory allocation
  * - Implements version-specific optimizations for PHP 8.3+ and 8.2+
  * - Handles string deduplication for short keys
  */
static zend_always_inline void simdjson_add_key_to_object(HashTable *ht, const char *str, size_t len, zval *value, simdjson_php_parser *parser) {
#if PHP_VERSION_ID >= 80300 // see simdjson_init_object
    if (UNEXPECTED(len <= 1)) {
        // Use interned string
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)str[0]) : ZSTR_EMPTY_ALLOC();
        zend_hash_update(ht, key, value);
    } else {
        simdjson_hash_str_add_or_update(ht, str, len, value, parser);
    }
#else
    zend_string *key;
    if (UNEXPECTED(len <= 1)) {
        key = len == 1 ? ZSTR_CHAR((unsigned char)str[0]) : ZSTR_EMPTY_ALLOC();
    } else {
#if PHP_VERSION_ID >= 80200
        zend_ulong h = zend_inline_hash_func(str, len);
        key = simdjson_dedup_key(parser, str, len, h);
#else
        key = simdjson_string_init(str, len);
#endif // PHP_VERSION_ID >= 80200
    }
    zend_hash_update(ht, key, value);
    zend_string_release_ex(key, 0);
#endif // PHP_VERSION_ID >= 80300
}

static zend_always_inline void simdjson_set_zval_to_int64(zval *zv, int64_t value) {
    ZVAL_LONG(zv, value);
}

/** Integers that do not fit into 64 bits are converted to double, the same way as json_decode() does */
static zend_always_inline void simdjson_set_zval_to_bigint(zval *zv, std::string_view digits) {
    ZVAL_DOUBLE(zv, simdjson::internal::from_chars(digits.data(), digits.data() + digits.size()));
}

// True when the first element of an array is a bounded scalar or a string,
// i.e. when the tag-dispatch fill loops may run. Arrays led by a container
// keep the legacy loop verbatim: arrays of objects are the common JSON row
// shape and gain nothing from the dispatch, so they must not pay the
// per-element type compare either.
static zend_always_inline bool simdjson_head_is_scalar(simdjson::dom::array array) {
    switch ((*array.begin()).type()) {
        case simdjson::dom::element_type::INT64:
        case simdjson::dom::element_type::UINT64:
        case simdjson::dom::element_type::DOUBLE:
        case simdjson::dom::element_type::BOOL:
        case simdjson::dom::element_type::NULL_VALUE:
        case simdjson::dom::element_type::STRING:
            return true;
        default:
            return false;
    }
}

static void simdjson_create_array(simdjson_php_parser *parser, simdjson::dom::element element, zval *return_value) {
    switch (element.type()) {
        //ASCII sort
        case simdjson::dom::element_type::STRING : {
            std::string_view value = element.get_string().value_unsafe();
            simdjson_set_zval_to_string(return_value, value.data(), value.size());
            break;
        }
        case simdjson::dom::element_type::BIGINT :
            simdjson_set_zval_to_bigint(return_value, element.get_bigint().value_unsafe());
            break;
        case simdjson::dom::element_type::INT64 :
            simdjson_set_zval_to_int64(return_value, element.get_int64().value_unsafe());
            break;
            /* UINT64 is used for positive values exceeding INT64_MAX */
        case simdjson::dom::element_type::UINT64 :
            ZVAL_DOUBLE(return_value, (double)element.get_uint64().value_unsafe());
            break;
        case simdjson::dom::element_type::DOUBLE :
            ZVAL_DOUBLE(return_value, element.get_double().value_unsafe());
            break;
        case simdjson::dom::element_type::BOOL :
            ZVAL_BOOL(return_value, element.get_bool().value_unsafe());
            break;
        case simdjson::dom::element_type::NULL_VALUE :
            ZVAL_NULL(return_value);
            break;
        case simdjson::dom::element_type::ARRAY : {
            const auto json_array = element.get_array().value_unsafe();
            if (json_array.size() == 0) {
                /* Reuse the immutable empty array to save memory */
                ZVAL_EMPTY_ARRAY(return_value);
                break;
            } else if (UNEXPECTED(json_array.size() == 0xFFFFFF)) {
                /* Support array that contains more that 0xFFFFFF elements */
                zend_array *arr = simdjson_init_packed_array(return_value, 0xFFFFFF);
                for (simdjson::dom::element child : json_array) {
             	   zval array_element;
          	       simdjson_create_array(parser, child, &array_element);
         	       zend_hash_next_index_insert_new(arr, &array_element);
         	   }
               break;
            }

            zend_array *arr = simdjson_init_packed_array(return_value, json_array.size());
#if PHP_VERSION_ID >= 80200
            /* Optimised variant of adding elements to array with known size available since PHP 8.2 */
            ZEND_HASH_FILL_PACKED(arr) {
                /* Tag-dispatch fill: scalar and string elements are written
                 * straight into the fill slot, skipping the per-element
                 * simdjson_create_array() call and its type switch (the call
                 * cannot be inlined: the function is recursive). The lead-type
                 * check keeps every payload that cannot benefit — arrays led
                 * by a container — on the legacy loop verbatim, so no shape
                 * pays the dispatch without gaining from it. */
                if (UNEXPECTED(!simdjson_head_is_scalar(json_array))) {
                    for (simdjson::dom::element child : json_array) {
                        simdjson_create_array(parser, child, __fill_val);
                        ZEND_HASH_FILL_NEXT();
                    }
                } else {
                    for (simdjson::dom::element child : json_array) {
                        switch (child.type()) {
                            case simdjson::dom::element_type::INT64:
                                ZVAL_LONG(__fill_val, child.get_int64().value_unsafe());
                                break;
                            case simdjson::dom::element_type::UINT64:
                                /* Parity with the generic path: UINT64 materializes as double */
                                ZVAL_DOUBLE(__fill_val, (double) child.get_uint64().value_unsafe());
                                break;
                            case simdjson::dom::element_type::DOUBLE:
                                ZVAL_DOUBLE(__fill_val, child.get_double().value_unsafe());
                                break;
                            case simdjson::dom::element_type::BOOL:
                                ZVAL_BOOL(__fill_val, child.get_bool().value_unsafe());
                                break;
                            case simdjson::dom::element_type::NULL_VALUE:
                                ZVAL_NULL(__fill_val);
                                break;
                            case simdjson::dom::element_type::STRING:
                                simdjson_set_zval_to_string(__fill_val, child.get_c_str().value_unsafe(), child.get_string_length().value_unsafe());
                                break;
                            default:
                                /* Containers, bigints */
                                simdjson_create_array(parser, child, __fill_val);
                                break;
                        }
                        ZEND_HASH_FILL_NEXT();
                    }
                }
            } ZEND_HASH_FILL_END();
#else
            for (simdjson::dom::element child : json_array) {
                zval array_element;
                simdjson_create_array(parser, child, &array_element);
                zend_hash_next_index_insert_new(arr, &array_element);
            }
#endif
            break;
        }
        case simdjson::dom::element_type::OBJECT : {
            const auto json_object = element.get_object().value_unsafe();
            if (json_object.size() == 0) {
                /* Reuse the immutable empty array to save memory */
                ZVAL_EMPTY_ARRAY(return_value);
                break;
            }

            zend_array *ht = simdjson_init_mixed_array(return_value, json_object.size());

            if (UNEXPECTED(json_object.size() == 0xFFFFFF)) {
                /* Support objects that contains more that 0xFFFFFF elements */
                for (simdjson::dom::key_value_pair field : json_object) {
                    zval array_element;
                    simdjson_create_array(parser, field.value, &array_element);
                    zend_string *key = simdjson_string_init(field.key.data(), field.key.size());
                    zend_symtable_update(ht, key, &array_element);
                    zend_string_release_ex(key, 0);
                }
                break;
            }

            for (simdjson::dom::key_value_pair field : json_object) {
                zval array_element;
                simdjson_create_array(parser, field.value, &array_element);
                simdjson_add_key_to_symtable(ht, field.key.data(), field.key.size(), &array_element, parser);
            }
            break;
        }
        default:
            ZEND_UNREACHABLE();
    }
}

static simdjson_php_error_code simdjson_create_object(simdjson_php_parser *parser, simdjson::dom::element element, zval *return_value) {
    switch (element.type()) {
        //ASCII sort
        case simdjson::dom::element_type::STRING : {
            std::string_view value = element.get_string().value_unsafe();
            simdjson_set_zval_to_string(return_value, value.data(), value.size());
            break;
        }
        case simdjson::dom::element_type::BIGINT :
            simdjson_set_zval_to_bigint(return_value, element.get_bigint().value_unsafe());
            break;
        case simdjson::dom::element_type::INT64 :
            simdjson_set_zval_to_int64(return_value, element.get_int64().value_unsafe());
            break;
            /* UINT64 is used for positive values exceeding INT64_MAX */
        case simdjson::dom::element_type::UINT64 :
            ZVAL_DOUBLE(return_value, (double)element.get_uint64().value_unsafe());
            break;
        case simdjson::dom::element_type::DOUBLE :
            ZVAL_DOUBLE(return_value, element.get_double().value_unsafe());
            break;
        case simdjson::dom::element_type::BOOL :
            ZVAL_BOOL(return_value, element.get_bool().value_unsafe());
            break;
        case simdjson::dom::element_type::NULL_VALUE :
            ZVAL_NULL(return_value);
            break;
        case simdjson::dom::element_type::ARRAY : {
            const auto json_array = element.get_array().value_unsafe();
            if (json_array.size() == 0) {
                /* Reuse the immutable empty array to save memory */
                ZVAL_EMPTY_ARRAY(return_value);
                return simdjson::SUCCESS;
            }

            HashTable *arr = simdjson_init_packed_array(return_value, json_array.size());

#if PHP_VERSION_ID >= 80200
            /* Optimised variant of adding elements to array with known size available since PHP 8.2 */
            /* Tag-dispatch fill, mirror of the packed array fill in
             * simdjson_create_array: scalars and strings are materialized
             * directly and never fail (simdjson_create_object only returns
             * errors for object property names and nested containers); the
             * lead-type check keeps every payload that cannot benefit on the
             * legacy loop verbatim. Elements go through the ZEND_HASH_FILL
             * macros instead of zend_hash_next_index_insert_new(): the table
             * is pre-sized to json_array.size(), and the insert API is an
             * exported out-of-line call into PHP that re-checks packed mode,
             * the next index and the capacity on every element. On the error
             * path the fill counters are synchronized (FILL_FINISH) before the
             * cleanup destructor, so a partially materialized array is
             * destroyed exactly like one filled through per-element inserts. */
            ZEND_HASH_FILL_PACKED(arr) {
                if (UNEXPECTED(!simdjson_head_is_scalar(json_array))) {
                    for (simdjson::dom::element child : json_array) {
                        simdjson_php_error_code error = simdjson_create_object(parser, child, __fill_val);
                        if (UNEXPECTED(error)) {
                            ZEND_HASH_FILL_FINISH();
                            zval_ptr_dtor(return_value);
                            ZVAL_NULL(return_value);
                            return error;
                        }
                        ZEND_HASH_FILL_NEXT();
                    }
                } else {
                    for (simdjson::dom::element child : json_array) {
                        switch (child.type()) {
                            case simdjson::dom::element_type::INT64:
                                ZVAL_LONG(__fill_val, child.get_int64().value_unsafe());
                                break;
                            case simdjson::dom::element_type::UINT64:
                                /* Parity with the generic path: UINT64 materializes as double */
                                ZVAL_DOUBLE(__fill_val, (double) child.get_uint64().value_unsafe());
                                break;
                            case simdjson::dom::element_type::DOUBLE:
                                ZVAL_DOUBLE(__fill_val, child.get_double().value_unsafe());
                                break;
                            case simdjson::dom::element_type::BOOL:
                                ZVAL_BOOL(__fill_val, child.get_bool().value_unsafe());
                                break;
                            case simdjson::dom::element_type::NULL_VALUE:
                                ZVAL_NULL(__fill_val);
                                break;
                            case simdjson::dom::element_type::STRING:
                                simdjson_set_zval_to_string(__fill_val, child.get_c_str().value_unsafe(), child.get_string_length().value_unsafe());
                                break;
                            default: {
                                /* Containers, bigints */
                                simdjson_php_error_code error = simdjson_create_object(parser, child, __fill_val);
                                if (UNEXPECTED(error)) {
                                    ZEND_HASH_FILL_FINISH();
                                    zval_ptr_dtor(return_value);
                                    ZVAL_NULL(return_value);
                                    return error;
                                }
                                break;
                            }
                        }
                        ZEND_HASH_FILL_NEXT();
                    }
                }
            } ZEND_HASH_FILL_END();
#else
            for (simdjson::dom::element child : json_array) {
                zval value;
                simdjson_php_error_code error = simdjson_create_object(parser, child, &value);
                if (UNEXPECTED(error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return error;
                }
                zend_hash_next_index_insert_new(arr, &value);
            }
#endif
            break;
        }
        case simdjson::dom::element_type::OBJECT : {
            const auto json_object = element.get_object().value_unsafe();
            HashTable *ht = simdjson_init_object(return_value, json_object.size());

            if (UNEXPECTED(json_object.size() == 0xFFFFFF)) {
                // The DOM member count is saturated, so the property table may need to grow.
                for (simdjson::dom::key_value_pair field : json_object) {
                    const char *data = field.key.data();
                    size_t size = field.key.size();
                    if (UNEXPECTED(size > 0 && data[0] == '\0')) {
                        zval_ptr_dtor(return_value);
                        ZVAL_NULL(return_value);
                        return SIMDJSON_PHP_ERR_INVALID_PHP_PROPERTY;
                    }

                    zval value;
                    simdjson_php_error_code error = simdjson_create_object(parser, field.value, &value);
                    if (UNEXPECTED(error)) {
                        zval_ptr_dtor(return_value);
                        ZVAL_NULL(return_value);
                        return error;
                    }

                    zend_string *key = simdjson_string_init(data, size);
                    zend_hash_update(ht, key, &value);
                    zend_string_release_ex(key, 0);
                }
                break;
            }

            for (simdjson::dom::key_value_pair field : json_object) {
                const char *data = field.key.data();
                size_t size = field.key.size();
                if (UNEXPECTED(data[0] == '\0' && size > 0)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    /* Use a number that won't be in the simdjson bindings */
                    return SIMDJSON_PHP_ERR_INVALID_PHP_PROPERTY;
                }
                zval value;
                simdjson_php_error_code error = simdjson_create_object(parser, field.value, &value);
                if (UNEXPECTED(error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return error;
                }

                simdjson_add_key_to_object(ht, data, size, &value, parser);
            }
            break;
        }
        default:
            ZEND_UNREACHABLE();
    }
    return simdjson::SUCCESS;
}

/* }}} */

PHP_SIMDJSON_API simdjson_php_parser* php_simdjson_create_parser(void) /* {{{ */ {
    auto parser = new simdjson_php_parser();
    parser->parser.number_as_string(true);
    return parser;
}

PHP_SIMDJSON_API void php_simdjson_free_parser(simdjson_php_parser* parser) /* {{{ */ {
#if PHP_VERSION_ID >= 80200
    // Release key strings held by the dedup cache
    if (parser->dedup_used) {
        simdjson_dedup_cache_release(parser);
    }
#endif
    delete parser;
}

static simdjson_php_error_code simdjson_convert_element(simdjson::dom::element element, zval *return_value, bool associative, simdjson_php_parser *parser)  {
#if PHP_VERSION_ID >= 80200
    // More than half of the dedup cache is filled with keys from previously decoded
    // structures, so make space for new keys before decoding the next structure
    if (UNEXPECTED(parser->dedup_used > SIMDJSON_DEDUP_STRING_COUNT / 2)) {
        simdjson_dedup_cache_release(parser);
    }
#endif
    if (associative) {
        simdjson_create_array(parser, element, return_value);
        return simdjson::SUCCESS;
    } else {
        return simdjson_create_object(parser, element, return_value);
    }
}

static simdjson_php_error_code simdjson_ondemand_validate(simdjson::ondemand::value element, size_t max_depth) {
    if (UNEXPECTED(element.current_depth() >= max_depth)) {
        return simdjson::DEPTH_ERROR;
    }

    switch (SIMDJSON_PHP_VALUE(element.type())) {
        case simdjson::ondemand::json_type::array:
            for (auto child : element.get_array()) {
                SIMDJSON_PHP_TRY(simdjson_ondemand_validate(SIMDJSON_PHP_VALUE(child), max_depth));
            }
            break;
        case simdjson::ondemand::json_type::object:
            for (auto field : element.get_object()) {
                SIMDJSON_PHP_TRY(simdjson_ondemand_validate(SIMDJSON_PHP_VALUE(field).value(), max_depth));
            }
            break;
        case simdjson::ondemand::json_type::number:
            return simdjson_number_error(element.get_number().error());
        case simdjson::ondemand::json_type::string:
            return element.get_raw_json_string().error();
        case simdjson::ondemand::json_type::boolean:
            return element.get_bool().error();
        case simdjson::ondemand::json_type::null:
            return element.is_null().error();
        default:
            ZEND_UNREACHABLE();
    }
    return simdjson::SUCCESS;
}

// Decode simple and common JSON values without allocating and using simdjson parser
bool simdjson_simple_decode(const char *json, size_t len, zval *return_value, bool associative) {
    if (len == 2) {
        // Empty object
        if (json[0] == '{' && json[1] == '}') {
            if (associative) {
                RETVAL_EMPTY_ARRAY();
            } else {
                simdjson_init_object(return_value, 0);
            }
            return true;

        // Empty array
        } else if (json[0] == '[' && json[1] == ']') {
            RETVAL_EMPTY_ARRAY();
            return true;
        }
    } else if (len == 4) {
        if (memcmp(json, "true", 4) == 0) {
            RETVAL_TRUE;
            return true;
        } else if (memcmp(json, "null", 4) == 0) {
            RETVAL_NULL();
            return true;
        }
    } else if (len == 5 && memcmp(json, "false", 5) == 0) {
        RETVAL_FALSE;
        return true;
    }
    return false;
}

PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_validate(simdjson_php_parser* parser, const zend_string *json, size_t depth) {
    simdjson::padded_string jsonbuffer;
    simdjson::ondemand::document doc;
    simdjson::ondemand::value value;

    SIMDJSON_PHP_TRY(parser->ondemand_parser.allocate(ZSTR_LEN(json), depth));
    SIMDJSON_PHP_TRY(parser->ondemand_parser.iterate(simdjson_padded_string_view(json, jsonbuffer)).get(doc));

    // In case document is just scalar type, directly return error code
    switch (SIMDJSON_PHP_VALUE(doc.type())) {
        case simdjson::ondemand::json_type::number:
            return simdjson_number_error(doc.get_number().error());
        case simdjson::ondemand::json_type::string:
            return doc.get_raw_json_string().error();
        case simdjson::ondemand::json_type::boolean:
            return doc.get_bool().error();
        case simdjson::ondemand::json_type::null:
            return doc.is_null().error();
        default:
           break; // all other values intentionally ignored
    }

    SIMDJSON_PHP_TRY(doc.get(value));
    SIMDJSON_PHP_TRY(simdjson_ondemand_validate(value, depth));

    if (UNEXPECTED(!doc.at_end())) {
        return simdjson::TRAILING_CONTENT;
    }

    return simdjson::SUCCESS;
}

PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_parse(simdjson_php_parser* parser, const zend_string *json, zval *return_value, bool associative, size_t depth) /* {{{ */ {
    simdjson::dom::element doc;

    SIMDJSON_PHP_TRY(build_parsed_json_cust(parser, doc, ZSTR_VAL(json), ZSTR_LEN(json), simdjson_realloc_needed(json), depth));
    return simdjson_convert_element(doc, return_value, associative, parser);
}

PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_parse_buffer(simdjson_php_parser* parser, const char *json, size_t len, zval *return_value, bool associative, size_t depth) /* {{{ */ {
    simdjson::dom::element doc;

    SIMDJSON_PHP_TRY(build_parsed_json_cust(parser, doc, json, len, false, depth));
    return simdjson_convert_element(doc, return_value, associative, parser);
}

/* }}} */
PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_key_value(simdjson_php_parser* parser, const zend_string *json, const char *key, zval *return_value, bool associative,
                              size_t depth) /* {{{ */ {
    simdjson::dom::element doc;
    simdjson::dom::element element;
    SIMDJSON_PHP_TRY(build_parsed_json_cust(parser, doc, ZSTR_VAL(json), ZSTR_LEN(json), simdjson_realloc_needed(json), depth));
    SIMDJSON_PHP_TRY(get_key_with_optional_prefix(doc, key).get(element));
    return simdjson_convert_element(element, return_value, associative, parser);
}

/* }}} */

PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_key_exists(simdjson_php_parser* parser, const zend_string *json, const char *key) {
    simdjson::padded_string jsonbuffer;
    simdjson::ondemand::document doc;

    SIMDJSON_PHP_TRY(parser->ondemand_parser.iterate(simdjson_padded_string_view(json, jsonbuffer)).get(doc));
    return get_key_with_optional_prefix_ondemand(doc, key).error();
}

PHP_SIMDJSON_API simdjson_php_error_code php_simdjson_key_count(simdjson_php_parser* parser, const zend_string *json, const char *key, zval *return_value) {
    simdjson::padded_string jsonbuffer;
    simdjson::ondemand::document doc;
    simdjson::ondemand::value value;
    simdjson::ondemand::json_type type;

    SIMDJSON_PHP_TRY(parser->ondemand_parser.iterate(simdjson_padded_string_view(json, jsonbuffer)).get(doc));
    SIMDJSON_PHP_TRY(get_key_with_optional_prefix_ondemand(doc, key).get(value));
    SIMDJSON_PHP_TRY(value.type().get(type));

    size_t key_count;
    switch (type) {
        case simdjson::ondemand::json_type::array:
            SIMDJSON_PHP_TRY(value.count_elements().get(key_count));
            break;

        case simdjson::ondemand::json_type::object:
            SIMDJSON_PHP_TRY(value.count_fields().get(key_count));
            break;

        default:
            return SIMDJSON_PHP_ERR_KEY_COUNT_NOT_COUNTABLE;
    }

    ZVAL_LONG(return_value, key_count);
    return simdjson::SUCCESS;
}
