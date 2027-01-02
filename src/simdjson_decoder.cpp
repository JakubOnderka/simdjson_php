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

#define SIMDJSON_DEPTH_CHECK_THRESHOLD 100000

/*
 * Lower an oversized depth request to a behaviorally equivalent value.
 *
 * set_max_depth() maps stage 2 stacks proportional to depth (9 bytes per
 * unit, retained until the parser reallocates), while the extension accepts
 * depths up to simdjson::SIMDJSON_MAX_DEPTH (php_simdjson.cpp), so an
 * unclamped request can retain gigabytes. A `len`-byte document cannot nest
 * deeper than `len` even when malformed, so reducing an excessive request
 * to SIMDJSON_DEPTH_CHECK_THRESHOLD (small documents) or 2 * len (large
 * ones) cannot change any parse outcome; both floors stay high enough to
 * keep stacks from reallocating as documents grow. Depth already bounded by
 * the parser's current max_depth is passed through unchanged.
 */
static zend_always_inline size_t simdjson_clamp_depth(size_t parser_max_depth, size_t depth, size_t len) {
    if (UNEXPECTED(depth > SIMDJSON_DEPTH_CHECK_THRESHOLD) && depth > len && depth > parser_max_depth) {
        if (len < SIMDJSON_DEPTH_CHECK_THRESHOLD) {
            depth = SIMDJSON_DEPTH_CHECK_THRESHOLD;
        } else if (depth > len * 2) {
            // In callers, simdjson_validate_depth ensures depth <= SIMDJSON_MAX_DEPTH (which is <= SIZE_MAX/8),
            // so len * 2 is even smaller than the previous depth and won't overflow.
            depth = len * 2;
        }
    }
    return depth;
}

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
    // A conforming pointer already begins with '/', so it needs nothing and at_pointer() takes it as
    // a view: the documented spelling then copies nothing. Only the tolerated form that omits the
    // slash has to be rebuilt to prepend it, and it is built in one step into a buffer sized for the
    // result. The pointer only has to outlive the call, which resolves it before returning.
    if (UNEXPECTED(!json_pointer.empty() && json_pointer[0] != '/')) {
        std::string std_pointer;
        std_pointer.reserve(json_pointer.size() + 1);
        std_pointer.push_back('/');
        std_pointer.append(json_pointer.data(), json_pointer.size());
        return doc.at_pointer(std_pointer);
    }
    return doc.at_pointer(json_pointer);
}

static inline simdjson::simdjson_result<simdjson::ondemand::value>
get_key_with_optional_prefix_ondemand(simdjson::ondemand::document &doc, std::string_view json_pointer) {
    /* https://www.rfc-editor.org/rfc/rfc6901.html */
    /* TODO: Deprecate in a subsequent minor release and remove in a major release to comply with the standard. */
    // See get_key_with_optional_prefix: the '/'-prefixed pointer is passed through untouched and only
    // the pointer omitting it is copied.
    if (UNEXPECTED(!json_pointer.empty() && json_pointer[0] != '/')) {
        std::string std_pointer;
        std_pointer.reserve(json_pointer.size() + 1);
        std_pointer.push_back('/');
        std_pointer.append(json_pointer.data(), json_pointer.size());
        return doc.at_pointer(std_pointer);
    }
    return doc.at_pointer(json_pointer);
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
    depth = simdjson_clamp_depth(parser->parser.max_depth(), depth, len);

    /* Single allocate() request per parse: it resizes capacity and
     * max_depth to exactly what is asked and leaves a matching dimension
     * untouched, so the steady state is two comparisons. Capacity is
     * doubled only on a new payload high-water and only below the
     * parser-reuse threshold (larger payloads get a fresh parser per call
     * and pay the exact size); the slack lets later payloads in the same
     * request skip reallocating the stage-1 structural indexes (4 bytes
     * per capacity byte). It does not cover the document tape (~8 B per
     * byte) or string pool (~1.7 B per byte), which parse()'s
     * ensure_capacity() grows to the exact payload length anyway.
     * Re-requesting the current capacity when the payload still fits keeps
     * a depth-driven resize from discarding the slack. Depth passes
     * through unchanged: stage 2 enforces it per call and it may shrink. */
    size_t capacity = parser->parser.capacity();
    if (UNEXPECTED(len > capacity)) {
        capacity = len <= SIMDJSON_CAPACITY_RECLAIM_THRESHOLD ? 2 * len : len;
        /* parse()'s ensure_capacity() floors capacity at
         * dom::MINIMAL_DOCUMENT_CAPACITY (a fresh parser starts at 0), so
         * requesting less would reallocate the indexes again inside
         * parse(). */
        if (capacity < simdjson::dom::MINIMAL_DOCUMENT_CAPACITY) {
            capacity = simdjson::dom::MINIMAL_DOCUMENT_CAPACITY;
        }
    }
    SIMDJSON_PHP_TRY(parser->parser.allocate(capacity, depth));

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

/* Dynamic counterpart for on-demand decoding, where the object size is unknown. */
static zend_always_inline void simdjson_hash_str_add_or_update_dynamic(HashTable *ht, const char *str, size_t len, zval *pData, simdjson_php_parser *parser) {
    zend_ulong h = zend_inline_hash_func(str, len);
    Bucket *p = simdjson_hash_str_find_bucket(ht, str, len, h);
    if (UNEXPECTED(p)) {
        zval *data = &p->val;
        zval_ptr_dtor(data);
        ZVAL_COPY_VALUE(data, pData);
        return;
    }

    zend_string *key = simdjson_dedup_key(parser, str, len, h);
    // Link the entry like simdjson_hash_str_add_or_update: the bucket was already searched, so
    // zend_hash_update() would search it again and add-ref and release the key again. The only
    // difference is the table is not pre-sized, so make room (this also real-initializes an
    // object properties table that zend_std_get_properties left uninitialized) before linking.
    if (UNEXPECTED(ht->nNumUsed >= ht->nTableSize) || UNEXPECTED(HT_FLAGS(ht) & HASH_FLAG_UNINITIALIZED)) {
        zend_hash_extend(ht, ht->nTableSize > 0 ? ht->nTableSize * 2 : 8, false);
    }
    ZEND_ASSERT(!(HT_FLAGS(ht) & HASH_FLAG_PACKED)); // string keys require a mixed table
    uint32_t idx = ht->nNumUsed++;
    ht->nNumOfElements++;
    p = ht->arData + idx;
    p->key = key; // the bucket takes over the caller's reference, so no add-ref
    p->h = h;
    HT_FLAGS(ht) &= ~HASH_FLAG_STATIC_KEYS;
    ZVAL_COPY_VALUE(&p->val, pData);
    uint32_t nIndex = h | ht->nTableMask;
    Z_NEXT(p->val) = HT_HASH(ht, nIndex);
    HT_HASH(ht, nIndex) = HT_IDX_TO_HASH(idx);
}
#endif // PHP_VERSION_ID >= 80200

/*
 * Update-or-add of an interned key (one byte or empty) into a mixed table, replacing a
 * zend_hash_update() call. Not reusing simdjson_hash_str_find_bucket(): it matches bytes,
 * while the caller's interned zend_string lets pointer equality decide the key. grow
 * matches the dynamic linker's capacity handling; static paths pre-size the table.
 */
static zend_always_inline void simdjson_add_key_interned(HashTable *ht, zend_string *key, zval *pData, bool grow) {
    zend_ulong h = zend_string_hash_val(key);
    Bucket *arData = ht->arData;
    uint32_t idx = HT_HASH_EX(arData, h | ht->nTableMask);
    while (idx != HT_INVALID_IDX) {
        Bucket *p = HT_HASH_TO_BUCKET_EX(arData, idx);
        if (p->h == h && p->key != NULL && zend_string_equals(p->key, key)) {
            zval *data = &p->val;
            zval_ptr_dtor(data);
            ZVAL_COPY_VALUE(data, pData);
            return;
        }
        idx = Z_NEXT(p->val);
    }
    if (grow && (UNEXPECTED(ht->nNumUsed >= ht->nTableSize) || UNEXPECTED(HT_FLAGS(ht) & HASH_FLAG_UNINITIALIZED))) {
        zend_hash_extend(ht, ht->nTableSize > 0 ? ht->nTableSize * 2 : 8, false);
    }
    ZEND_ASSERT(!(HT_FLAGS(ht) & HASH_FLAG_PACKED));
    idx = ht->nNumUsed++;
    ht->nNumOfElements++;
    Bucket *p = ht->arData + idx;
    p->key = key;
    p->h = h;
    ZVAL_COPY_VALUE(&p->val, pData);
    uint32_t nIndex = h | ht->nTableMask;
    Z_NEXT(p->val) = HT_HASH(ht, nIndex);
    HT_HASH(ht, nIndex) = HT_IDX_TO_HASH(idx);
}

static zend_always_inline void simdjson_add_key_to_symtable(HashTable *ht, const char *buf, size_t len, zval *value, simdjson_php_parser *parser) {
#if PHP_VERSION_ID >= 80200
    zend_ulong idx;
    if (UNEXPECTED(ZEND_HANDLE_NUMERIC_STR(buf, len, idx))) {
        // if index is inter in string format, use integer as index
        zend_hash_index_update(ht, idx, value);
    } else if (UNEXPECTED(len <= 1)) {
        // Use interned string
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)buf[0]) : ZSTR_EMPTY_ALLOC();
        simdjson_add_key_interned(ht, key, value, false);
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
        simdjson_add_key_interned(ht, key, value, false);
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

static zend_always_inline void simdjson_add_key_to_symtable_dynamic(HashTable *ht, const char *buf, size_t len, zval *value, simdjson_php_parser *parser) {
#if PHP_VERSION_ID >= 80200
    zend_ulong idx;
    if (UNEXPECTED(ZEND_HANDLE_NUMERIC_STR(buf, len, idx))) {
        zend_hash_index_update(ht, idx, value);
    } else if (UNEXPECTED(len <= 1)) {
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)buf[0]) : ZSTR_EMPTY_ALLOC();
        simdjson_add_key_interned(ht, key, value, true);
    } else {
        simdjson_hash_str_add_or_update_dynamic(ht, buf, len, value, parser);
    }
#else
    simdjson_add_key_to_symtable(ht, buf, len, value, parser);
#endif
}

static zend_always_inline void simdjson_add_key_to_object_dynamic(HashTable *ht, const char *str, size_t len, zval *value, simdjson_php_parser *parser) {
#if PHP_VERSION_ID >= 80200
    if (UNEXPECTED(len <= 1)) {
        zend_string *key = len == 1 ? ZSTR_CHAR((unsigned char)str[0]) : ZSTR_EMPTY_ALLOC();
        simdjson_add_key_interned(ht, key, value, true);
    } else {
        simdjson_hash_str_add_or_update_dynamic(ht, str, len, value, parser);
    }
#else
    simdjson_add_key_to_object(ht, str, len, value, parser);
#endif
}

static zend_always_inline void simdjson_set_zval_to_int64(zval *zv, int64_t value) {
    ZVAL_LONG(zv, value);
}

/** Integers that do not fit into 64 bits are converted to double, the same way as json_decode() does */
static zend_always_inline void simdjson_set_zval_to_bigint(zval *zv, std::string_view digits) {
    ZVAL_DOUBLE(zv, simdjson::internal::from_chars(digits.data(), digits.data() + digits.size()));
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
                for (simdjson::dom::element child : json_array) {
                    simdjson_create_array(parser, child, __fill_val);
                    ZEND_HASH_FILL_NEXT();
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

            /* Per-field type dispatch: in real payloads (twitter.json style) the
             * overwhelming majority of object field values are scalars, usually
             * strings, and each one used to pay a recursive call into
             * simdjson_create_array with its own dispatch. Scalars are written
             * straight into the zval here. No head guard (probing the first
             * field's type to pick a loop variant) is used: object field values
             * are scalar-dominated no matter what type the first field has, and
             * the guarded variant measured strictly worse. */
            for (simdjson::dom::key_value_pair field : json_object) {
                zval array_element;
                const simdjson::dom::element value = field.value;
                {
                    switch (value.type()) {
                        case simdjson::dom::element_type::STRING: {
                            std::string_view str = value.get_string().value_unsafe();
                            simdjson_set_zval_to_string(&array_element, str.data(), str.size());
                            break;
                        }
                        case simdjson::dom::element_type::INT64:
                            simdjson_set_zval_to_int64(&array_element, value.get_int64().value_unsafe());
                            break;
                            /* UINT64 is used for positive values exceeding INT64_MAX */
                        case simdjson::dom::element_type::UINT64:
                            ZVAL_DOUBLE(&array_element, (double) value.get_uint64().value_unsafe());
                            break;
                        case simdjson::dom::element_type::DOUBLE:
                            ZVAL_DOUBLE(&array_element, value.get_double().value_unsafe());
                            break;
                        case simdjson::dom::element_type::BOOL:
                            ZVAL_BOOL(&array_element, value.get_bool().value_unsafe());
                            break;
                        case simdjson::dom::element_type::NULL_VALUE:
                            ZVAL_NULL(&array_element);
                            break;
                        default:
                            simdjson_create_array(parser, value, &array_element);
                    }
                }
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

            /* Per-field type dispatch, mirror of the associative materializer:
             * scalar field values (mostly strings in typical JSON) skip the
             * recursive call into simdjson_create_object. Scalar arms cannot
             * fail, so the error plumbing only applies to the recursive path. */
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
                const simdjson::dom::element element_value = field.value;
                {
                    switch (element_value.type()) {
                        case simdjson::dom::element_type::STRING: {
                            std::string_view str = element_value.get_string().value_unsafe();
                            simdjson_set_zval_to_string(&value, str.data(), str.size());
                            break;
                        }
                        case simdjson::dom::element_type::INT64:
                            simdjson_set_zval_to_int64(&value, element_value.get_int64().value_unsafe());
                            break;
                            /* UINT64 is used for positive values exceeding INT64_MAX */
                        case simdjson::dom::element_type::UINT64:
                            ZVAL_DOUBLE(&value, (double) element_value.get_uint64().value_unsafe());
                            break;
                        case simdjson::dom::element_type::DOUBLE:
                            ZVAL_DOUBLE(&value, element_value.get_double().value_unsafe());
                            break;
                        case simdjson::dom::element_type::BOOL:
                            ZVAL_BOOL(&value, element_value.get_bool().value_unsafe());
                            break;
                        case simdjson::dom::element_type::NULL_VALUE:
                            ZVAL_NULL(&value);
                            break;
                        default:
                            {
                                simdjson_php_error_code error = simdjson_create_object(parser, element_value, &value);
                                if (UNEXPECTED(error)) {
                                    zval_ptr_dtor(return_value);
                                    ZVAL_NULL(return_value);
                                    return error;
                                }
                            }
                    }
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
    simdjson::dom::element doc;
    /*
     * Parse exactly like simdjson_decode() (build_parsed_json_cust: the shared
     * depth clamp, the parser's exact per-call depth, stage 1 + stage 2 with
     * full escape/UTF-8 and number validation), without converting the result
     * to PHP values. This makes simdjson_validate() agree with
     * simdjson_decode() by construction.
     */
    return build_parsed_json_cust(parser, doc, ZSTR_VAL(json), ZSTR_LEN(json), simdjson_realloc_needed(json), depth);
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

/*
 * Support code for simdjson_decode_many() / SimdJsonDecodeIterator, which lazily decode a
 * string containing one or more concatenated JSON documents (e.g. NDJSON / JSON Lines), using
 * simdjson's on-demand parser::iterate_many() API to parse one document at a time.
 */

// Recursively converts an on-demand JSON value (i.e. anything nested inside a document) into a zval.
static simdjson_php_error_code
simdjson_ondemand_create_value(simdjson_php_parser *parser, simdjson::ondemand::value element, zval *return_value, bool associative, size_t max_depth, size_t nonempty_depth) {
    // Depth is enforced exactly like simdjson_decode, which delegates the limit to simdjson's stage 2:
    // a level is opened only when the parser descends into a NON-EMPTY container, so empty containers
    // add no level (a documented simdjson_decode quirk). nonempty_depth is the count of non-empty
    // containers open above this element; the check runs when this element opens a non-empty container.

    simdjson::ondemand::json_type type;
    SIMDJSON_PHP_TRY(element.type().get(type));

    switch (type) {
        case simdjson::ondemand::json_type::string: {
            std::string_view value;
            SIMDJSON_PHP_TRY(element.get_string().get(value));
            simdjson_set_zval_to_string(return_value, value.data(), value.size());
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::number: {
            simdjson::ondemand::number number;
            SIMDJSON_PHP_TRY(element.get_number().get(number));
            if (number.is_int64()) {
                simdjson_set_zval_to_int64(return_value, number.get_int64());
            } else if (number.is_uint64()) {
                /* UINT64 is used for positive values exceeding INT64_MAX */
                ZVAL_DOUBLE(return_value, (double) number.get_uint64());
            } else {
                ZVAL_DOUBLE(return_value, number.get_double());
            }
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::boolean: {
            bool value;
            SIMDJSON_PHP_TRY(element.get_bool().get(value));
            ZVAL_BOOL(return_value, value);
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::null: {
            // type() only inspects the first byte, so a token like "nul"/"nope" is reported as null
            // without being validated; is_null() parses the whole "null" literal and returns its error.
            bool is_null;
            SIMDJSON_PHP_TRY(element.is_null().get(is_null));
            ZVAL_NULL(return_value);
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::array: {
            simdjson::ondemand::array array;
            SIMDJSON_PHP_TRY(element.get_array().get(array));
            array_init(return_value);
            HashTable *ht = Z_ARRVAL_P(return_value);
            // Opening a non-empty array takes one level; an empty array (loop never runs) takes none.
            size_t child_nonempty_depth = nonempty_depth + 1;
            bool depth_checked = false;
            for (auto child : array) {
                if (UNEXPECTED(!depth_checked)) {
                    depth_checked = true;
                    if (UNEXPECTED(child_nonempty_depth >= max_depth)) {
                        zval_ptr_dtor(return_value);
                        ZVAL_NULL(return_value);
                        return simdjson::DEPTH_ERROR;
                    }
                }
                // Extract the child explicitly and, on error, destroy the array we just allocated in
                // return_value before returning: the on-demand iterator can yield an error element at
                // any point, and returning early without cleanup would leak the partially-built array.
                simdjson::ondemand::value child_value;
                simdjson_php_error_code child_error = (simdjson_php_error_code) child.get(child_value);
                if (UNEXPECTED(child_error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return child_error;
                }
                zval value;
                simdjson_php_error_code error = simdjson_ondemand_create_value(parser, child_value, &value, associative, max_depth, child_nonempty_depth);
                if (UNEXPECTED(error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return error;
                }
                zend_hash_next_index_insert_new(ht, &value);
            }
            if (ht->nNumUsed == 0) {
                zval_ptr_dtor(return_value);
                ZVAL_EMPTY_ARRAY(return_value);
            }
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::object: {
            simdjson::ondemand::object object;
            SIMDJSON_PHP_TRY(element.get_object().get(object));
            HashTable *ht = associative ? simdjson_init_mixed_array(return_value, 0) : simdjson_init_object(return_value, 0);
            // Opening a non-empty object takes one level; an empty object (loop never runs) takes none.
            size_t child_nonempty_depth = nonempty_depth + 1;
            bool depth_checked = false;

            for (auto field_result : object) {
                if (UNEXPECTED(!depth_checked)) {
                    depth_checked = true;
                    if (UNEXPECTED(child_nonempty_depth >= max_depth)) {
                        zval_ptr_dtor(return_value);
                        ZVAL_NULL(return_value);
                        return simdjson::DEPTH_ERROR;
                    }
                }
                // Extract the field explicitly and, on error, destroy the object we allocated in
                // return_value before returning: the on-demand iterator can yield an error field at
                // any point, and returning early without cleanup would leak the partially-built object.
                auto field_result_copy = field_result;
                simdjson_php_error_code field_error = (simdjson_php_error_code) field_result_copy.error();
                if (UNEXPECTED(field_error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return field_error;
                }
                simdjson::ondemand::field field = field_result_copy.value_unsafe();
                std::string_view key;
                simdjson_php_error_code key_error = (simdjson_php_error_code) field.unescaped_key().get(key);
                if (UNEXPECTED(key_error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return key_error;
                }

                if (!associative && UNEXPECTED(key.size() > 0 && key.data()[0] == '\0')) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return SIMDJSON_PHP_ERR_INVALID_PHP_PROPERTY;
                }

                zval value;
                simdjson_php_error_code error = simdjson_ondemand_create_value(parser, field.value(), &value, associative, max_depth, child_nonempty_depth);
                if (UNEXPECTED(error)) {
                    zval_ptr_dtor(return_value);
                    ZVAL_NULL(return_value);
                    return error;
                }

                if (!associative && ht == NULL) {
                    ht = zend_std_get_properties(Z_OBJ_P(return_value));
                }
                if (associative) {
                    simdjson_add_key_to_symtable_dynamic(ht, key.data(), key.size(), &value, parser);
                } else {
                    simdjson_add_key_to_object_dynamic(ht, key.data(), key.size(), &value, parser);
                }
            }
            if (associative && ht->nNumUsed == 0) {
                zval_ptr_dtor(return_value);
                ZVAL_EMPTY_ARRAY(return_value);
            }
            return simdjson::SUCCESS;
        }
        default:
            // type() reports json_type::unknown as a successful result for unrecognized tokens
            // (e.g. "xyz"), so this is reachable malformed input, not an impossible state: surface a
            // parse error instead of falling into the unreachable default (undefined behavior).
            return simdjson::TAPE_ERROR;
    }
}

// Converts the root value of an on-demand document (from a document_stream) into a zval.
static simdjson_php_error_code
simdjson_ondemand_create_document(simdjson_php_parser *parser, simdjson::ondemand::document_reference doc, zval *return_value, bool associative, size_t max_depth) {
    simdjson::ondemand::json_type type;
    SIMDJSON_PHP_TRY(doc.type().get(type));

    switch (type) {
        case simdjson::ondemand::json_type::string: {
            std::string_view value;
            SIMDJSON_PHP_TRY(doc.get_string().get(value));
            simdjson_set_zval_to_string(return_value, value.data(), value.size());
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::number: {
            simdjson::ondemand::number number;
            SIMDJSON_PHP_TRY(doc.get_number().get(number));
            if (number.is_int64()) {
                simdjson_set_zval_to_int64(return_value, number.get_int64());
            } else if (number.is_uint64()) {
                ZVAL_DOUBLE(return_value, (double) number.get_uint64());
            } else {
                ZVAL_DOUBLE(return_value, number.get_double());
            }
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::boolean: {
            bool value;
            SIMDJSON_PHP_TRY(doc.get_bool().get(value));
            ZVAL_BOOL(return_value, value);
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::null: {
            // Validate the literal: type() classifies any 'n'-prefixed root token as null, so
            // "nul"/"nope" would otherwise decode to null; is_null() rejects them (see create_value).
            bool is_null;
            SIMDJSON_PHP_TRY(doc.is_null().get(is_null));
            ZVAL_NULL(return_value);
            return simdjson::SUCCESS;
        }
        case simdjson::ondemand::json_type::array:
        case simdjson::ondemand::json_type::object: {
            simdjson::ondemand::value value;
            SIMDJSON_PHP_TRY(doc.get_value().get(value));
            return simdjson_ondemand_create_value(parser, value, return_value, associative, max_depth, 0);
        }
        default:
            // See simdjson_ondemand_create_value: type() can return json_type::unknown for a
            // malformed root token; report a parse error instead of asserting this is unreachable.
            return simdjson::TAPE_ERROR;
    }
}

struct simdjson_decode_iterator_state {
    simdjson_php_parser *parser;
    simdjson::padded_string buffer;
    // Set (with an extra reference held) when the buffer is reused directly from the
    // zend_string instead of being copied into `buffer`; kept alive for the whole
    // lifetime of the iterator since the stream reads from it lazily on each advance().
    zend_string *json;
    simdjson::ondemand::document_stream stream;
    simdjson::ondemand::document_stream::iterator it;
    // Stable base pointer and total length of the full input (ZSTR_VAL(json) when reused,
    // otherwise buffer.data()). The stream always reads a suffix of this buffer; when a
    // document does not fit the current batch the batch grows and iteration resumes at an
    // offset into this same input, so the buffer must stay alive for the whole iterator.
    const char *input_data;
    size_t input_len;
    // Absolute offset into input_data where the current stream's view begins (0 initially,
    // advanced when a batch overflows and iteration resumes).
    size_t view_offset;
    // Current batch size; doubled on demand when a document exceeds it.
    size_t batch_size;
    bool associative;
    size_t depth;
    zend_long index;
    bool finished;
};

simdjson_decode_iterator_state *
simdjson_decode_iterator_create(const zend_string *json, bool associative, size_t depth, size_t batch_size, simdjson_php_error_code *error) {
    *error = simdjson::SUCCESS;

    if (batch_size == 0) {
        // Same default simdjson itself uses for parser::iterate_many(). It is only a starting size: a
        // document that does not fit it grows the batch (see simdjson_decode_iterator_grow), so a
        // caller raises $batch_size to tune throughput, never to make a large document decodable.
        batch_size = simdjson::ondemand::DEFAULT_BATCH_SIZE;
    }

    simdjson_decode_iterator_state *state = new simdjson_decode_iterator_state();
    state->parser = php_simdjson_create_parser();
    state->json = NULL;
    state->associative = associative;
    // Same safe reduction the one-shot parse applies (see simdjson_clamp_depth): stage 2
    // stacks are proportional to the requested depth and no document of a len-byte input
    // can nest deeper than len, so an excessive request is lowered here; storing the
    // lowered value keeps grow() and the PHP-side check on the same effective limit.
    state->depth = simdjson_clamp_depth(state->parser->ondemand_parser.max_depth(), depth, ZSTR_LEN(json));
    state->index = -1;
    state->finished = false;

    // Same heuristic used by simdjson_padded_string_view(): reuse the zend_string's own
    // buffer directly (avoiding a copy of potentially the whole input) when there is enough
    // spare capacity after it for simdjson's required padding; otherwise fall back to a copy.
    // Since the stream reads from the buffer lazily on each advance(), an extra reference to
    // the zend_string must be kept alive for as long as the iterator itself.
    simdjson::padded_string_view view;
    if (UNEXPECTED(simdjson_realloc_needed(json))) {
        state->buffer = simdjson::padded_string(ZSTR_VAL(json), ZSTR_LEN(json));
        // padded_string's constructor never throws: when the copy cannot be allocated it silently
        // leaves a null buffer (data() == nullptr) and a zero length. Converting that to a
        // padded_string_view still yields a "valid" view, so iterate_many() below would treat a
        // non-empty $json as empty input and the iterator would yield zero documents without ever
        // raising an error. Detect the failed copy and report it instead. allocate_padded_buffer()
        // succeeds even for a zero-length copy, so a null buffer here can only mean out-of-memory.
        if (UNEXPECTED(state->buffer.data() == nullptr)) {
            *error = simdjson::MEMALLOC;
            php_simdjson_free_parser(state->parser);
            delete state;
            return NULL;
        }
        view = state->buffer;
        state->input_data = state->buffer.data();
    } else {
        zend_string *json_mut = const_cast<zend_string *>(json);
        GC_ADDREF(json_mut);
        state->json = json_mut;
        view = simdjson::padded_string_view(ZSTR_VAL(json), ZSTR_LEN(json), ZSTR_LEN(json) + simdjson::SIMDJSON_PADDING);
        state->input_data = ZSTR_VAL(json_mut);
    }
    state->input_len = ZSTR_LEN(json);
    state->view_offset = 0;
    state->batch_size = batch_size;

    // simdjson enforces a nesting limit internally when descending: the on-demand development checks
    // (turned on for PHP debug builds by php_simdjson.h) count *every* container, including empty ones,
    // whereas simdjson_decode -- and the manual non-empty check in simdjson_ondemand_create_value --
    // do not count empty containers. Handing the parser one extra level keeps that internal backstop
    // from rejecting a document simdjson_decode accepts (an over-limit document still hits the manual
    // check first, so this relaxes only the backstop, never the effective limit the caller asked for).
    // Saturates at simdjson::SIMDJSON_MAX_DEPTH so an already-maximal depth does not push allocate()
    // over its cap (that value is exactly what set_max_depth rejects beyond).
    size_t ondemand_max_depth = depth < simdjson::SIMDJSON_MAX_DEPTH ? depth + 1 : depth;

    auto alloc_error = state->parser->ondemand_parser.allocate(batch_size, ondemand_max_depth);
    if (UNEXPECTED(alloc_error)) {
        *error = (simdjson_php_error_code) alloc_error;
        if (state->json) {
            zend_string_release_ex(state->json, 0);
        }
        php_simdjson_free_parser(state->parser);
        delete state;
        return NULL;
    }

    auto stream_result = state->parser->ondemand_parser.iterate_many(view, batch_size);
    if (UNEXPECTED(stream_result.error())) {
        *error = (simdjson_php_error_code) stream_result.error();
        if (state->json) {
            zend_string_release_ex(state->json, 0);
        }
        php_simdjson_free_parser(state->parser);
        delete state;
        return NULL;
    }
    state->stream = std::move(stream_result.value_unsafe());

    return state;
}

void simdjson_decode_iterator_free(simdjson_decode_iterator_state *state) {
    if (state) {
        // Tear down the document stream before releasing the input it reads. When simdjson threading
        // is enabled, a stream runs stage 1 in a background worker that reads the input directly (for
        // a reused zend_string buffer); destroying the stream stops and joins that worker. Reset it
        // first (its move-assignment stops the worker) so the input can never be freed while a worker
        // still reads it, then free the parser and the remaining members.
        state->stream = simdjson::ondemand::document_stream();
        if (state->json) {
            zend_string_release_ex(state->json, 0);
            state->json = NULL;
        }
        php_simdjson_free_parser(state->parser);
        delete state;
    }
}

zend_long simdjson_decode_iterator_current_index(const simdjson_decode_iterator_state *state) {
    return state ? state->index : -1;
}

// Length of a leading UTF-8 BOM, exactly as iterate_many() detects and skips one. Every offset the
// resulting stream reports is relative to the view *after* that BOM, so turning one back into an
// offset into the full input has to add this length back.
static size_t simdjson_leading_bom_len(const char *data, size_t len) {
    return (len >= 3 && memcmp(data, "\xEF\xBB\xBF", 3) == 0) ? 3 : 0;
}

// Grows the batch and resumes iteration when a document does not fit the current batch (simdjson
// surfaces this as CAPACITY). Returns simdjson::SUCCESS when a new, larger stream is ready (its first
// document is the one that overflowed), simdjson::CAPACITY when growth cannot make progress and the
// caller should report the overflow, or the allocation/stream error that actually stopped growth: an
// out-of-memory here must not be reported to the caller as an oversized document. The batch that
// failed to load begins at size_in_bytes() - truncated_bytes() within the current view; simdjson
// places batch boundaries only on document boundaries, so resuming the view there re-parses nothing
// the caller has already received. The batch is doubled on each call (bounded by the remaining input
// plus padding, which is always large enough to hold the whole tail), so this terminates in
// O(log document_size) steps.
static simdjson_php_error_code simdjson_decode_iterator_grow(simdjson_decode_iterator_state *state) {
    // The BOM length is recomputed from the view this stream was opened on rather than remembered, so
    // it cannot disagree with it; it is non-zero only when the input started with a BOM, since a
    // resumed view begins on a document boundary.
    size_t bom_len = simdjson_leading_bom_len(state->input_data + state->view_offset, state->input_len - state->view_offset);
    size_t resume_in_view = state->stream.size_in_bytes() - state->stream.truncated_bytes();
    size_t resume = state->view_offset + bom_len + resume_in_view;
    if (resume >= state->input_len) {
        return simdjson::CAPACITY;
    }
    size_t remaining = state->input_len - resume;

    size_t new_batch = state->batch_size * 2;
    if (new_batch < state->batch_size) { // size_t overflow: fall back to the whole tail
        new_batch = remaining + simdjson::SIMDJSON_PADDING;
    }
    size_t fit = remaining + simdjson::SIMDJSON_PADDING; // a batch this large always holds the tail
    if (new_batch > fit) {
        new_batch = fit;
    }
    // The parser rejects any capacity above its maximum (SIMDJSON_MAXSIZE_BYTES), so an
    // uncapped request would surface CAPACITY for a stream whose overflowing document does
    // fit that maximum. Capping keeps progress possible; termination is untouched because
    // the check below still fails once a batch at the maximum has itself overflowed.
    if (new_batch > simdjson::SIMDJSON_MAXSIZE_BYTES) {
        new_batch = simdjson::SIMDJSON_MAXSIZE_BYTES;
    }
    if (new_batch <= state->batch_size) {
        // already sized to the whole tail and still overflowing: cannot grow further
        return simdjson::CAPACITY;
    }

    size_t max_depth = state->depth < simdjson::SIMDJSON_MAX_DEPTH ? state->depth + 1 : state->depth;
    auto alloc_error = state->parser->ondemand_parser.allocate(new_batch, max_depth);
    if (UNEXPECTED(alloc_error)) {
        return (simdjson_php_error_code) alloc_error;
    }
    auto stream_result = state->parser->ondemand_parser.iterate_many(
        simdjson::padded_string_view(state->input_data + resume, remaining, remaining + simdjson::SIMDJSON_PADDING),
        new_batch);
    if (UNEXPECTED(stream_result.error())) {
        return (simdjson_php_error_code) stream_result.error();
    }
    // Replacing the stream stops any (threaded) stage-1 worker via move-assignment before the old
    // iterator is repositioned; the input buffer itself is never freed here, only re-windowed.
    state->stream = std::move(stream_result.value_unsafe());
    state->view_offset = resume;
    state->batch_size = new_batch;
    return simdjson::SUCCESS;
}

bool simdjson_decode_iterator_advance(simdjson_decode_iterator_state *state, zval *return_value, simdjson_php_error_code *error) {
    *error = simdjson::SUCCESS;
    if (!state || state->finished) {
        return false;
    }

    // Position on the next document. On the first call (and after every batch growth) the iterator is
    // (re)opened at the start of the current stream; otherwise it is advanced by one. A CAPACITY error
    // means the next document is too large for the batch: grow the batch, resume from the first
    // un-yielded document, and retry, so oversized documents are handled transparently instead of
    // throwing. Any other error is surfaced to the caller unchanged.
    bool position_at_begin = (state->index < 0);
    for (;;) {
        if (position_at_begin) {
            // First call (or after a grow): fetch the initial position. state->index only becomes
            // >= 0 after a successful advance, so this is taken once per stream.
            state->it = state->stream.begin();
        } else {
            ++state->it;
        }

        auto it_error = state->it.error();
        if (EXPECTED(it_error != simdjson::CAPACITY)) {
            if (state->it.at_end()) {
                // simdjson stops cleanly after the last complete document and only reports leftover
                // bytes (e.g. a truncated final document) through truncated_bytes(). Treat a non-empty
                // remainder as invalid input so a broken trailing document raises an exception instead
                // of silently ending iteration. Empty input and trailing whitespace leave
                // truncated_bytes() at zero.
                if (UNEXPECTED(state->stream.truncated_bytes() > 0)) {
                    state->finished = true;
                    *error = simdjson::TAPE_ERROR;
                    return false;
                }
                state->finished = true;
                return false;
            }
            if (UNEXPECTED(it_error)) {
                state->finished = true;
                *error = (simdjson_php_error_code) it_error;
                return false;
            }
            break; // positioned on a valid document
        }

        // CAPACITY: grow the batch and resume from the overflowing document. Whatever stopped the
        // growth is reported, so a failed re-allocation surfaces as an out-of-memory instead of being
        // mistaken for a document that is merely too large for the batch.
        simdjson_php_error_code grow_error = simdjson_decode_iterator_grow(state);
        if (UNEXPECTED(grow_error != simdjson::SUCCESS)) {
            state->finished = true;
            *error = grow_error;
            return false;
        }
        position_at_begin = true;
    }

    simdjson::ondemand::document_reference doc = (*state->it).value_unsafe();

#if PHP_VERSION_ID >= 80200
    // Make space for new keys before decoding the next document, same as simdjson_convert_element.
    if (UNEXPECTED(state->parser->dedup_used > SIMDJSON_DEDUP_STRING_COUNT / 2)) {
        simdjson_dedup_cache_release(state->parser);
    }
#endif

    simdjson_php_error_code convert_error = simdjson_ondemand_create_document(state->parser, doc, return_value, state->associative, state->depth);
    if (UNEXPECTED(convert_error)) {
        state->finished = true;
        *error = convert_error;
        return false;
    }

    state->index++;
    return true;
}
