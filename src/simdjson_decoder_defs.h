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

// Payloads up to this size are parsed with the request-reused parser
// (simdjson_get_reused_parser() in php_simdjson.cpp); larger ones get a
// fresh parser per call. Also gates the capacity pre-growth in
// build_parsed_json_cust().
#define SIMDJSON_CAPACITY_RECLAIM_THRESHOLD 1024 * 1024 * 1 // 1MB

// Open addressing cache is sized so that at most half of the slots are ever
// occupied (SIMDJSON_DEDUP_STRING_COUNT unique keys max), so probes always end
// on an empty slot.
#define SIMDJSON_DEDUP_CACHE_SIZE (SIMDJSON_DEDUP_STRING_COUNT * 2)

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

// Opaque state backing SimdJsonDecodeIterator / simdjson_decode_iterate().
// Lazily parses a string containing one or more concatenated JSON documents,
// using simdjson's ondemand parser::iterate_many() API, one document at a time.
struct simdjson_decode_iterator_state;

/**
 * Creates the state for simdjson_decode_iterate().
 *
 * On success, returns a non-NULL state (the caller must eventually free it with
 * simdjson_decode_iterator_free()) and sets *error to 0.
 * On failure, returns NULL and sets *error to the simdjson error code.
 */
simdjson_decode_iterator_state *simdjson_decode_iterator_create(const zend_string *json, bool associative, size_t depth, size_t batch_size, simdjson_php_error_code *error);

/** Releases all resources owned by state. state may be NULL. */
void simdjson_decode_iterator_free(simdjson_decode_iterator_state *state);

/**
 * Advances the iterator to the next document and decodes it into *return_value.
 *
 * Returns true if a document was decoded into *return_value (the iterator's current index was
 * incremented).
 * Returns false if the stream is exhausted (in which case *error is left at 0) or if an
 * unrecoverable parse/decode error occurred (in which case *error is set to a non-zero simdjson
 * error code). Once this returns false, the iterator is considered finished.
 */
bool simdjson_decode_iterator_advance(simdjson_decode_iterator_state *state, zval *return_value, simdjson_php_error_code *error);

/**
 * Returns the 0-based index of the document last successfully produced by
 * simdjson_decode_iterator_advance(), or -1 if no document has been produced yet.
 */
zend_long simdjson_decode_iterator_current_index(const simdjson_decode_iterator_state *state);

#endif
