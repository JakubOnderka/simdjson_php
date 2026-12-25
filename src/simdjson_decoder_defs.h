/*
  +----------------------------------------------------------------------+
  | simdjson_php                                                         |
  +----------------------------------------------------------------------+
  | This source file is subject to version 2.0 of the Apache license,    |
  | that is bundled with this package in the file LICENSE, and is        |
  | available through the world-wide-web at the following url:           |
  | http://www.apache.org/licenses/LICENSE-2.0.html                      |
  +----------------------------------------------------------------------+
  | Author: Tyson Andre <tandre@php.net>                                 |
  +----------------------------------------------------------------------+
*/
#ifndef SIMDJSON_PHP_BINDINGS_IMPL_H
#define SIMDJSON_PHP_BINDINGS_IMPL_H

#include "php.h"
#include "simdjson.h"

// Payloads up to this size are parsed with the request-reused parser: a
// lazily created module-global parser (see simdjson_get_reused_parser() in
// php_simdjson.cpp) shared by all decodes within one request and freed in
// RSHUTDOWN, so its buffers are retained across calls but not across
// requests. Larger payloads get a fresh parser per call. Also gates the
// capacity pre-growth in build_parsed_json_cust().
#define SIMDJSON_CAPACITY_RECLAIM_THRESHOLD 1024 * 1024 * 1 // 1MB

// Open addressing cache is sized so that at most half of the slots are ever
// occupied (SIMDJSON_DEDUP_STRING_COUNT unique keys max), so probes always end
// on an empty slot.
#define SIMDJSON_DEDUP_CACHE_SIZE (SIMDJSON_DEDUP_STRING_COUNT * 2)

#if PHP_VERSION_ID >= 80600
// Since PHP 8.6, HT_SIZE_* macros was converted to functions, so we have to compute array size
#define SIMDJSON_DEDUP_DATA_SIZE(nTableSize) \
    ((size_t)nTableSize) * sizeof(Bucket) + ((size_t)(-((uint32_t)(-(nTableSize + nTableSize))))) * sizeof(uint32_t)
#else
#define SIMDJSON_DEDUP_DATA_SIZE(nTableSize) \
    HT_SIZE_EX(nTableSize, HT_SIZE_TO_MASK(nTableSize))
#endif

bool simdjson_realloc_needed(const zend_string *str);
bool simdjson_simple_decode(const char *json, size_t len, zval *return_value, bool associative);

// NOTE: Namespaces are C++ only functionality.
// To expose this functionality to other C PECLs,
// bindings.h exposes a forward class declaration of a class that only wraps simdjson::dom::parser
struct simdjson_php_parser {
public:
    simdjson::dom::parser parser;
    simdjson::ondemand::parser ondemand_parser;
#if PHP_VERSION_ID >= 80200
    // Flat open-addressed cache of deduplicated key strings. Each occupied slot
    // (key != NULL) owns one reference to its string; references are dropped on
    // cache reset and on parser destruction. The member initializers make the
    // empty-cache state explicit: the probe loop and the release path must never
    // depend on `new simdjson_php_parser()` happening to zero these POD members,
    // which value-initialization only guarantees while this struct keeps its
    // implicitly-declared default constructor.
    struct simdjson_dedup_slot {
        zend_ulong h = 0;
        zend_string *key = nullptr;
    } dedup_cache[SIMDJSON_DEDUP_CACHE_SIZE];
    uint32_t dedup_used = 0;
#endif
};

#endif
