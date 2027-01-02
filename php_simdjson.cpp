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
  +----------------------------------------------------------------------+
*/

extern "C" {
#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "zend_exceptions.h"
#include "main/SAPI.h"
#include "ext/standard/info.h"
#include "ext/spl/spl_exceptions.h"
#include "ext/json/php_json.h" /* For php_json_serializable_ce */
#include "zend_interfaces.h" /* For zend_ce_iterator */

#include "php_simdjson.h"

/**
 * Both the declaration and the definition of PHP_SIMDJSON_API variables, functions must be within an 'extern "C"' block for Windows
 */
PHP_SIMDJSON_API zend_class_entry *simdjson_decoder_exception_ce;
PHP_SIMDJSON_API zend_class_entry *simdjson_encoder_exception_ce;
PHP_SIMDJSON_API zend_class_entry *simdjson_base64_encode_ce;

} /* end extern "C" */

/* C++ header file for simdjson_php helper methods/classes */
#include "src/simdjson_compatibility.h"
#include "src/simdjson_integer_writer.h"
#include "src/simdjson_smart_str.h"
#include "src/simdjson_decoder_defs.h"
#include "src/simdjson_encoder.h"
/* Single header file from fork of simdjson C project (to imitate php's handling of infinity/overflowing integers in json_decode) */
#include "src/simdjson.h"
#include "src/simdutf.h"

#include "simdjson_arginfo.h"

static zend_string *simdjson_json_empty_array;
zend_string *simdjson_json_serialize;

ZEND_DECLARE_MODULE_GLOBALS(simdjson);

static int le_simdjson_parser = 0;
static int le_simdjson_mapping = 0;

#define SIMDJSON_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(simdjson, v)

#define SIMDJSON_SHOULD_REUSE_PARSER(zstr_len) EXPECTED(zstr_len <= SIMDJSON_CAPACITY_RECLAIM_THRESHOLD)
#define SIMDJSON_PARAM_STREAM(stream) \
    do { \
    zval *res; \
    Z_PARAM_RESOURCE(res); \
    ZEND_ASSERT(Z_TYPE_P(res) == IS_RESOURCE); \
    php_stream_from_res(stream, Z_RES_P(res)); \
    } while (0);

// Get the parser reused by all decodes of the current request, to avoid
// allocating and freeing one per call. Created lazily, freed in RSHUTDOWN:
// not a process-wide singleton, and the capacity it grows does not survive.
static simdjson_php_parser *simdjson_get_reused_parser() {
    simdjson_php_parser *parser = SIMDJSON_G(parser);
    if (parser == NULL) {
        parser = php_simdjson_create_parser();
        SIMDJSON_G(parser) = parser;
        ZEND_ASSERT(parser != NULL);
    }
    return parser;
}

static ZEND_RSRC_DTOR_FUNC(simdjson_parser_dtor) {
    simdjson_php_parser *parser = (simdjson_php_parser *)res->ptr;
    res->ptr = NULL;
    if (parser != NULL) {
        php_simdjson_free_parser(parser);
    }
}

static simdjson_php_parser *simdjson_create_parser_owned(zend_resource **resource) {
    // Register an empty resource before allocating the parser. If registration
    // bails out, no malloc-backed parser exists to leak. The resource destructor
    // owns the parser until normal cleanup or request shutdown.
    *resource = zend_register_resource(NULL, le_simdjson_parser);
    if (*resource == NULL) {
        return NULL;
    }

    simdjson_php_parser *parser = php_simdjson_create_parser();
    if (parser == NULL) {
        zend_list_delete(*resource);
        *resource = NULL;
        return NULL;
    }
    (*resource)->ptr = parser;
    return parser;
}

static void simdjson_free_parser_owned(zend_resource *resource) {
    zend_list_delete(resource);
}

// The returned parser is valid only until the current request ends
// (RSHUTDOWN frees it); call again after any simdjson_cleanup().
PHP_SIMDJSON_API struct simdjson_php_parser *php_simdjson_get_default_singleton_parser(void) {
    return simdjson_get_reused_parser();
}

// The simdjson parser accepts strings with at most 32-bit lengths, for now.
#define SIMDJSON_MAX_DEPTH ((zend_long)((SIZE_MAX / 8) < (UINT32_MAX / 2) ? (SIZE_MAX / 8) : (UINT32_MAX / 2)))

static zend_always_inline bool simdjson_validate_depth(zend_long depth, const int arg_num) {
    if (UNEXPECTED(depth <= 0)) {
        zend_argument_value_error(arg_num, "must be greater than zero");
        return false;
    } else if (UNEXPECTED(depth > SIMDJSON_MAX_DEPTH)) {
        zend_argument_value_error(arg_num, "exceeds maximum allowed value of " ZEND_LONG_FMT, SIMDJSON_MAX_DEPTH);
        return false;
    }
    return true;
}

struct simdjson_stream_mapping {
    const char *data = nullptr;
    size_t len = 0;
    void *address = nullptr;
    size_t address_len = 0;
    zend_resource *resource = nullptr;
};

struct simdjson_mapping_node {
    void *address;
    size_t address_len;
};

static ZEND_RSRC_DTOR_FUNC(simdjson_mapping_dtor) {
    simdjson_mapping_node *node = (simdjson_mapping_node *)res->ptr;
#if defined(HAVE_MMAP) && SIMDJSON_HAS_UNISTD_H
    if (node->address != nullptr) {
        munmap(node->address, node->address_len);
        node->address = nullptr;
    }
#endif
    efree(node);
}

static void simdjson_stream_mapping_clear(simdjson_stream_mapping *mapping) {
    if (mapping->resource != nullptr) {
        zend_list_delete(mapping->resource);
        mapping->resource = nullptr;
    }
    mapping->data = nullptr;
    mapping->len = 0;
    mapping->address = nullptr;
    mapping->address_len = 0;
}

static bool simdjson_stream_mmap(php_stream *stream, zend_off_t file_size, simdjson_stream_mapping *mapping) {
    *mapping = {};

#if !defined(HAVE_MMAP) || !SIMDJSON_HAS_UNISTD_H
    (void)stream;
    (void)file_size;
    return false;
#else
    // mmap has big overhead for small files, so use it just for files that are bigger than 1 MB
    if (file_size < SIMDJSON_CAPACITY_RECLAIM_THRESHOLD || !php_stream_mmap_possible(stream)) {
        return false;
    }

    const zend_off_t position = stream->position;
    if (position < 0) {
        return false;
    }

    int fd = -1;
    if (php_stream_cast(stream, PHP_STREAM_AS_FD, (void **)&fd, 0) != SUCCESS || fd < 0) {
        return false;
    }

    if (file_size <= 0 || (uint64_t)file_size > (uint64_t)(SIZE_MAX - simdjson::SIMDJSON_PADDING) || position > file_size) {
        return false;
    }

    const size_t file_size_bytes = (size_t)file_size;
    const size_t offset = (size_t)position;
    const size_t mapped_len = file_size_bytes - offset;
    if (mapped_len == 0) {
        return false;
    }

    // The parser reads up to simdjson::SIMDJSON_PADDING bytes past the end of the
    // mapped data. The kernel zero-fills the remainder of the last page of a file
    // mapping, so when the file size is not a page multiple and that remainder is
    // at least SIMDJSON_PADDING bytes, the file mapping is already safely padded
    // and can be mapped directly. Otherwise (page-multiple size, or the padding
    // would cross the end of the mapping) reserve readable zero-filled padding
    // first; the MAP_FIXED file mapping then replaces only the file portion,
    // leaving the trailing anonymous pages intact.
    const long page_size = sysconf(_SC_PAGESIZE);
    const size_t last_page_bytes = page_size > 0 ? file_size_bytes % (size_t)page_size : 0;
    const bool mapping_pre_padded = page_size > 0 && last_page_bytes != 0
        && last_page_bytes + simdjson::SIMDJSON_PADDING <= (size_t)page_size;

    // Register tracking before mapping so a bailout cannot leave an untracked mapping.
    simdjson_mapping_node *node = (simdjson_mapping_node *)emalloc(sizeof(*node));
    if (node == nullptr) {
        return false;
    }
    node->address = nullptr;
    node->address_len = 0;
    mapping->resource = zend_register_resource(node, le_simdjson_mapping);
    if (mapping->resource == nullptr) {
        efree(node);
        return false;
    }

    void *file;
    size_t address_len;
    if (mapping_pre_padded) {
        file = mmap(nullptr, file_size_bytes, PROT_READ, MAP_SHARED, fd, 0);
        address_len = file_size_bytes;
    } else {
        const size_t total_size = file_size_bytes + simdjson::SIMDJSON_PADDING;
        void *anonymous = mmap(nullptr, total_size, PROT_READ, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (anonymous == MAP_FAILED) {
            simdjson_stream_mapping_clear(mapping);
            return false;
        }
        file = mmap(anonymous, file_size_bytes, PROT_READ, MAP_SHARED | MAP_FIXED, fd, 0);
        if (file == MAP_FAILED) {
            munmap(anonymous, total_size);
            simdjson_stream_mapping_clear(mapping);
            return false;
        }
        address_len = total_size;
    }
    if (file == MAP_FAILED) {
        simdjson_stream_mapping_clear(mapping);
        return false;
    }

    node->address = file;
    node->address_len = address_len;

    mapping->address = file;
    mapping->address_len = address_len;
    mapping->data = (const char *)file + offset;
    mapping->len = mapped_len;

#if defined(MADV_SEQUENTIAL)
    madvise(file, address_len, MADV_SEQUENTIAL);
#endif

    // Leave the stream at the end of the mapped input. Mapping cleanup only
    // releases the mapping and does not change the stream position.
    if (php_stream_seek(stream, file_size, SEEK_SET) != 0) {
        simdjson_stream_mapping_clear(mapping);
        php_stream_seek(stream, position, SEEK_SET);
        return false;
    }
    return true;
#endif
}

static void simdjson_stream_mmap_unmap(simdjson_stream_mapping *mapping) {
    simdjson_stream_mapping_clear(mapping);
}

// Simplified version of _php_stream_copy_to_mem that always allocate string with required padding (when with_padding)
// and returns char* instead of of zend_string* to avoid unnecessary overhead
template <bool with_padding> static char *simdjson_stream_copy_to_mem(php_stream *src, size_t size, size_t *len) {
    ssize_t ret = 0;
    char *ptr;
    size_t buflen;
    char* result;
    const int CHUNK_SIZE = 8192;

    /* disabling the read buffer allows doing the whole transfer
       in just one read() system call */
    if (php_stream_is(src, PHP_STREAM_IS_STDIO)) {
        php_stream_set_option(src, PHP_STREAM_OPTION_READ_BUFFER, PHP_STREAM_BUFFER_NONE, NULL);
    }

    /* avoid many reallocs by allocating a good-sized chunk to begin with, if
     * we can.  Note that the stream may be filtered, in which case the stat
     * result may be inaccurate, as the filter may inflate or deflate the
     * number of bytes that we can read.  In order to avoid an upsize followed
     * by a downsize of the buffer, overestimate by the CHUNK_SIZE size (which is
     * 8K).  */
    size_t remaining = 0;
    if (src->position >= 0 && (uint64_t)src->position < size) {
        remaining = size - (size_t)src->position;
    }
    buflen = ZEND_MM_ALIGNED_SIZE(remaining) + CHUNK_SIZE;

    result = (char*) emalloc(buflen);
    ptr = result;

    const int min_room = CHUNK_SIZE / 4;
    while ((ret = php_stream_read(src, ptr, buflen - *len)) > 0) {
        *len += ret;
        if (*len + min_room >= buflen) {
            buflen += CHUNK_SIZE;
            result = (char*) erealloc(result, buflen);
            ptr = result + *len;
        } else {
            ptr += ret;
        }
    }

    if (*len == 0) {
        efree(result);
        return NULL;
    }

    if (with_padding) {
        if (UNEXPECTED(*len + simdjson::SIMDJSON_PADDING > buflen)) {
            result = (char*) erealloc(result, ZEND_MM_ALIGNED_SIZE(*len + simdjson::SIMDJSON_PADDING));
        }

#ifdef ZEND_DEBUG
        // Set padding to zero to make valgrind happy
        memset(result + *len, 0, simdjson::SIMDJSON_PADDING);
#endif
    }

    return result;
}

PHP_FUNCTION(simdjson_validate) {
    zend_string *json = NULL;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STR(json)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 2)) {
        RETURN_THROWS();
    }

    // return_value will be overwritten by RETURN_TRUE in case it is simple value
    if (simdjson_simple_decode(ZSTR_VAL(json), ZSTR_LEN(json), return_value, true)) {
        GC_ADD_FLAGS(json, IS_STR_VALID_UTF8); // valid json is always valid UTF8 string
        RETURN_TRUE;
    }

    simdjson_php_error_code error;
    if (SIMDJSON_SHOULD_REUSE_PARSER(ZSTR_LEN(json))) {
        error = php_simdjson_validate(simdjson_get_reused_parser(), json, depth);
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_validate(simdjson_php_parser, json, depth);
        simdjson_free_parser_owned(parser_resource);
    }

    if (error) {
        RETURN_FALSE;
    } else {
        GC_ADD_FLAGS(json, IS_STR_VALID_UTF8); // valid json is always valid UTF8 string
        RETURN_TRUE;
    }
}

PHP_FUNCTION(simdjson_decode) {
    zend_bool associative = 0;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;
    zend_string *json = NULL;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_STR(json)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(associative)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 3)) {
        RETURN_THROWS();
    }

    if (simdjson_simple_decode(ZSTR_VAL(json), ZSTR_LEN(json), return_value, associative)) {
        return;
    }

    simdjson_php_error_code error;
    if (SIMDJSON_SHOULD_REUSE_PARSER(ZSTR_LEN(json))) {
        error = php_simdjson_parse(simdjson_get_reused_parser(), json, return_value, associative, depth);
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_parse(simdjson_php_parser, json, return_value, associative, depth);
        simdjson_free_parser_owned(parser_resource);
    }

    if (UNEXPECTED(error)) {
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }
}

#if PHP_VERSION_ID >= 80200
// In case whole data of temp stream is in memory, we can just read stream buffer without allocating new buffer
static zend_string* simdjson_temp_stream_memory_buffer(php_stream *stream) {
    // Partial copy of php_stream_temp_data struct that is not exported
    struct simdjson_php_stream_temp_data {
        php_stream *innerstream;
    };

    ZEND_ASSERT(php_stream_is(stream, PHP_STREAM_IS_TEMP));
    simdjson_php_stream_temp_data *ts = (simdjson_php_stream_temp_data*)stream->abstract;
    ZEND_ASSERT(ts != NULL);
    ZEND_ASSERT(ts->innerstream != NULL);
    if (php_stream_is(ts->innerstream, PHP_STREAM_IS_MEMORY)) {
        return php_stream_memory_get_buffer(ts->innerstream);
    }
    return NULL;
}
#endif

PHP_FUNCTION(simdjson_decode_from_stream) {
    zend_bool associative = 0;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;
    php_stream *stream;
    char *json;
    size_t len = 0;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        SIMDJSON_PARAM_STREAM(stream)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(associative)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 3)) {
        RETURN_THROWS();
    }

    simdjson_php_error_code error;

#if PHP_VERSION_ID >= 80200
    // For unfiltered memory and temp streams, parse data directly from buffer without allocating new space and copying to
    // new buffer
    if ((php_stream_is(stream, PHP_STREAM_IS_TEMP) || php_stream_is(stream, PHP_STREAM_IS_MEMORY)) && !php_stream_is_filtered(stream)) {
        zend_string* buffer;
        if (php_stream_is(stream, PHP_STREAM_IS_TEMP)) {
            buffer = simdjson_temp_stream_memory_buffer(stream);
            if (buffer == NULL) {
                // temp stream is not in memory
                goto standard_decoding;
            }
        } else {
            buffer = php_stream_memory_get_buffer(stream);
        }

        if (UNEXPECTED(simdjson_realloc_needed(buffer))) {
            goto standard_decoding; // skip fast path in case we need to reallocate string
        }

        size_t buffer_pos = MIN(stream->position, ZSTR_LEN(buffer));
        json = ZSTR_VAL(buffer) + buffer_pos;
        len = ZSTR_LEN(buffer) - buffer_pos;

        // Seek to end of stream
        php_stream_seek(stream, len, SEEK_CUR);

        if (simdjson_simple_decode(json, len, return_value, associative)) {
            return;
        }

        if (SIMDJSON_SHOULD_REUSE_PARSER(len)) {
            error = php_simdjson_parse_buffer(simdjson_get_reused_parser(), json, len, return_value, associative, depth);
        } else {
            zend_resource *parser_resource;
            simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
            error = php_simdjson_parse_buffer(simdjson_php_parser, json, len, return_value, associative, depth);
            simdjson_free_parser_owned(parser_resource);
        }

        if (UNEXPECTED(error)) {
            php_simdjson_throw_jsonexception(error);
            RETURN_THROWS();
        }
        return;
    }
#endif

standard_decoding:
    php_stream_statbuf ssbuf;
    if (php_stream_stat(stream, &ssbuf) != 0 || ssbuf.sb.st_size < 0) {
        ssbuf.sb.st_size = 0;
    }

    simdjson_stream_mapping mapping;
    if (simdjson_stream_mmap(stream, ssbuf.sb.st_size, &mapping)) {
        // No need to call simdjson_simple_decode as we mmap only files bigger that 1 MB
        // Also we don't need to check if we should reuse parser
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        len = mapping.len;
        error = php_simdjson_parse_buffer(simdjson_php_parser, mapping.data, len, return_value, associative, depth);
        simdjson_free_parser_owned(parser_resource);
        simdjson_stream_mmap_unmap(&mapping);
    } else {
        if ((json = simdjson_stream_copy_to_mem<true>(stream, ssbuf.sb.st_size, &len)) == NULL) {
            php_simdjson_throw_jsonexception(simdjson::EMPTY);
            RETURN_THROWS();
        }

        if (simdjson_simple_decode(json, len, return_value, associative)) {
            efree(json);
            return;
        }

        if (SIMDJSON_SHOULD_REUSE_PARSER(len)) {
            error = php_simdjson_parse_buffer(simdjson_get_reused_parser(), json, len, return_value, associative, depth);
        } else {
            zend_resource *parser_resource;
            simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
            error = php_simdjson_parse_buffer(simdjson_php_parser, json, len, return_value, associative, depth);
            simdjson_free_parser_owned(parser_resource);
        }

        efree(json);
    }

    if (UNEXPECTED(error)) {
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }
}

static bool simdjson_decode_from_input_check_max_size(zend_long len) {
    if (UNEXPECTED(SG(post_max_size) > 0 && len > SG(post_max_size))) {
        zend_throw_exception_ex(simdjson_decoder_exception_ce, SIMDJSON_PHP_ERR_INPUT_SIZE_EXCEEDS,
            "POST Content-Length of " ZEND_LONG_FMT " bytes exceeds the limit of " ZEND_LONG_FMT " bytes",
            len, SG(post_max_size)
        );
        return true;
    }
    return false;
}

PHP_FUNCTION(simdjson_decode_from_input) {
    zend_bool associative = 0;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;
    char *json;
    size_t len = 0;

    ZEND_PARSE_PARAMETERS_START(0, 2)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(associative)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 2)) {
        RETURN_THROWS();
    }

    simdjson_php_error_code error;
    php_stream *body;

    if ((body = SG(request_info).request_body)) { // request body was already processed
        if (SG(read_post_bytes) == 0) {
            php_simdjson_throw_jsonexception(simdjson::EMPTY);
            RETURN_THROWS();
        }

        if (simdjson_decode_from_input_check_max_size(SG(read_post_bytes))) {
            RETURN_THROWS();
        }

#if PHP_VERSION_ID >= 80200
        zend_string *membuf = simdjson_temp_stream_memory_buffer(body);
        if (membuf) {
            if (simdjson_simple_decode(ZSTR_VAL(membuf), ZSTR_LEN(membuf), return_value, associative)) {
                return;
            }
            // always use reused parser, as PHP stores max 64 kB (see SIMDJSON_SAPI_POST_BLOCK_SIZE) of body in memory
            error = php_simdjson_parse(simdjson_get_reused_parser(), membuf, return_value, associative, depth);
            if (UNEXPECTED(error)) {
                php_simdjson_throw_jsonexception(error);
                RETURN_THROWS();
            }
            return;
        }
#endif

        // rewind to start of the request
        php_stream_rewind(body);

        // Large file-backed request bodies can be parsed directly from mmap.
        // Other streams retain the padded-copy fallback below.
        php_stream_statbuf ssbuf;
        if (php_stream_stat(body, &ssbuf) != 0 || ssbuf.sb.st_size < 0) {
            ssbuf.sb.st_size = 0;
        }
        simdjson_stream_mapping mapping;
        if (simdjson_stream_mmap(body, ssbuf.sb.st_size, &mapping)) {
            // The mapping is large, so use a fresh parser and destroy it before
            // unmapping; it must not retain pointers into the mapped input.
            zend_resource *parser_resource;
            simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
            len = mapping.len;
            error = php_simdjson_parse_buffer(simdjson_php_parser, mapping.data, len, return_value, associative, depth);
            simdjson_free_parser_owned(parser_resource);
            simdjson_stream_mmap_unmap(&mapping);
            if (UNEXPECTED(error)) {
                php_simdjson_throw_jsonexception(error);
                RETURN_THROWS();
            }
            return;
        }
        php_stream_rewind(body);

        // copy stream to memory
        if ((json = simdjson_stream_copy_to_mem<true>(body, SG(read_post_bytes), &len)) == NULL) {
            php_simdjson_throw_jsonexception(simdjson::EMPTY);
            RETURN_THROWS();
        }
    } else {
        if (SG(request_info).content_length == 0) {
            php_simdjson_throw_jsonexception(simdjson::EMPTY);
            RETURN_THROWS();
        }
        if (SG(request_info).content_length < 0) {
            // I am not sure if content-length can be negative, so for now just throw exception
            zend_throw_exception(simdjson_decoder_exception_ce, "POST Content-Length is required", SIMDJSON_PHP_ERR_INPUT_SIZE_EXCEEDS);
            RETURN_THROWS();
        }
        if (SG(request_info).content_length > 0xFFFFFFFF) {
            php_simdjson_throw_jsonexception(simdjson::CAPACITY);
            RETURN_THROWS();
        }
        if (simdjson_decode_from_input_check_max_size(SG(request_info).content_length)) {
            RETURN_THROWS();
        }

        body = php_stream_temp_create_ex(TEMP_STREAM_DEFAULT, SIMDJSON_SAPI_POST_BLOCK_SIZE, PG(upload_tmp_dir));
        SG(request_info).request_body = body;

        // allocate buffer for whole request with padding
        json = (char*) emalloc(SG(request_info).content_length + simdjson::SIMDJSON_PADDING);

        // read data from sapi, read one byte more so we can check if provided data exceeds content-length
        len = sapi_read_post_block(json, SG(request_info).content_length + 1);

        if (UNEXPECTED(len > SG(request_info).content_length)) {
            efree(json);
            zend_throw_exception_ex(simdjson_decoder_exception_ce, SIMDJSON_PHP_ERR_INPUT_SIZE_EXCEEDS,
                "Actual POST length does not match Content-Length, and exceeds " ZEND_LONG_FMT " bytes",
                SG(request_info).content_length
            );
            RETURN_THROWS();
        }

#ifdef ZEND_DEBUG
        // Set padding to zero to make valgrind happy
        memset(json + len, 0, simdjson::SIMDJSON_PADDING);
#endif

        // write whole input buffer also to request_body, so it can be read later
        if (php_stream_write(body, json, len) != len) {
            php_stream_truncate_set_size(body, 0);
            php_error_docref(NULL, E_WARNING, "POST data can't be buffered; all data discarded");
        }
        php_stream_rewind(body);
    }

    if (simdjson_simple_decode(json, len, return_value, associative)) {
        efree(json);
        return;
    }

    if (SIMDJSON_SHOULD_REUSE_PARSER(len)) {
        error = php_simdjson_parse_buffer(simdjson_get_reused_parser(), json, len, return_value, associative, depth);
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_parse_buffer(simdjson_php_parser, json, len, return_value, associative, depth);
        simdjson_free_parser_owned(parser_resource);
    }

    efree(json);

    if (UNEXPECTED(error)) {
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }
}

PHP_FUNCTION(simdjson_key_value) {
    zend_string *json = NULL;
    zend_string *key = NULL;
    zend_bool associative = 0;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;

    ZEND_PARSE_PARAMETERS_START(2, 4)
        Z_PARAM_STR(json)
        Z_PARAM_STR(key)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(associative)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 4)) {
        RETURN_THROWS();
    }

    simdjson_php_error_code error;
    if (SIMDJSON_SHOULD_REUSE_PARSER(ZSTR_LEN(json))) {
        error = php_simdjson_key_value(simdjson_get_reused_parser(), json, ZSTR_VAL(key), return_value, associative, depth);
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_key_value(simdjson_php_parser, json, ZSTR_VAL(key), return_value, associative, depth);
        simdjson_free_parser_owned(parser_resource);
    }

    if (UNEXPECTED(error)) {
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }
}

PHP_FUNCTION(simdjson_key_count) {
    zend_string *json = NULL;
    zend_string *key = NULL;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;
    bool throw_if_uncountable = false;

    ZEND_PARSE_PARAMETERS_START(2, 4)
        Z_PARAM_STR(json)
        Z_PARAM_STR(key)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG(depth)
        Z_PARAM_BOOL(throw_if_uncountable)
    ZEND_PARSE_PARAMETERS_END();

    simdjson_php_error_code error;
    if (SIMDJSON_SHOULD_REUSE_PARSER(ZSTR_LEN(json))) {
        error = php_simdjson_key_count(simdjson_get_reused_parser(), json, ZSTR_VAL(key), return_value);
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_key_count(simdjson_php_parser, json, ZSTR_VAL(key), return_value);
        simdjson_free_parser_owned(parser_resource);
    }

    if (UNEXPECTED(error)) {
        if (error == SIMDJSON_PHP_ERR_KEY_COUNT_NOT_COUNTABLE && !throw_if_uncountable) {
            RETURN_LONG(0);
        }
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }
}

PHP_FUNCTION(simdjson_key_exists) {
    zend_string *json = NULL;
    zend_string *key = NULL;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;

    ZEND_PARSE_PARAMETERS_START(2, 3)
        Z_PARAM_STR(json)
        Z_PARAM_STR(key)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    simdjson_php_error_code error;
    if (SIMDJSON_SHOULD_REUSE_PARSER(ZSTR_LEN(json))) {
        error = php_simdjson_key_exists(simdjson_get_reused_parser(), json, ZSTR_VAL(key));
    } else {
        zend_resource *parser_resource;
        simdjson_php_parser *simdjson_php_parser = simdjson_create_parser_owned(&parser_resource);
        error = php_simdjson_key_exists(simdjson_php_parser, json, ZSTR_VAL(key));
        simdjson_free_parser_owned(parser_resource);
    }

    switch (error) {
        case simdjson::SUCCESS:
            RETURN_TRUE;
        case simdjson::NO_SUCH_FIELD:
        case simdjson::INDEX_OUT_OF_BOUNDS:
        case simdjson::INCORRECT_TYPE:
            RETURN_FALSE;
        default:
            php_simdjson_throw_jsonexception(error);
            RETURN_THROWS();
    }
}

PHP_FUNCTION(simdjson_cleanup) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_php_parser *parser = SIMDJSON_G(parser);
    if (EXPECTED(parser != NULL)) {
        php_simdjson_free_parser(parser);
        SIMDJSON_G(parser) = NULL;
    }
    RETURN_TRUE;
}

static bool simdjson_is_valid_utf8(zend_string* string) {
    // If string was already successfully validated, just return true
    if (ZSTR_IS_VALID_UTF8(string)) {
        return true;
    }

    bool is_valid = simdutf::validate_utf8(ZSTR_VAL(string), ZSTR_LEN(string));
    if (EXPECTED(is_valid)) {
        // String is UTF-8 valid, so we can also set proper flag
        GC_ADD_FLAGS(string, IS_STR_VALID_UTF8);
    }
    return is_valid;
}

PHP_FUNCTION(simdjson_is_valid_utf8) {
    zend_string *string;

    ZEND_PARSE_PARAMETERS_START(1, 1)
        Z_PARAM_STR(string)
    ZEND_PARSE_PARAMETERS_END();

    RETURN_BOOL(simdjson_is_valid_utf8(string));
}

#ifdef ZEND_FRAMELESS_FUNCTION
ZEND_FRAMELESS_FUNCTION(simdjson_is_valid_utf8, 1)
{
    zval str_tmp;
    zend_string *string;

    Z_FLF_PARAM_STR(1, string, str_tmp);

    ZVAL_BOOL(return_value, simdjson_is_valid_utf8(string));

flf_clean:
    Z_FLF_PARAM_FREE_STR(1, str_tmp);
}
#endif

static void simdjson_utf8_len(zend_string* string, zval* return_value) {
    // String is already marked as UTF-8 valid, so we can just count characters without validating
    if (EXPECTED(ZSTR_IS_VALID_UTF8(string))) {
        RETURN_LONG(simdutf::count_utf8(ZSTR_VAL(string), ZSTR_LEN(string)));
    }

    // Check if string is valid UTF-8 and count characters at the same time
    auto result = simdutf::validate_utf8_with_errors(ZSTR_VAL(string), ZSTR_LEN(string));
    if (result.is_err()) {
        RETURN_BOOL(false);
    }

    // String is UTF-8 valid, so we can also set proper flag
    GC_ADD_FLAGS(string, IS_STR_VALID_UTF8);

    RETURN_LONG(result.count);
}

PHP_FUNCTION(simdjson_utf8_len) {
	zend_string *string;

	ZEND_PARSE_PARAMETERS_START(1, 1)
		Z_PARAM_STR(string)
	ZEND_PARSE_PARAMETERS_END();

    simdjson_utf8_len(string, return_value);
}

#ifdef ZEND_FRAMELESS_FUNCTION
ZEND_FRAMELESS_FUNCTION(simdjson_utf8_len, 1)
{
    zval str_tmp;
    zend_string *string;

    Z_FLF_PARAM_STR(1, string, str_tmp);

    simdjson_utf8_len(string, return_value);

flf_clean:
    Z_FLF_PARAM_FREE_STR(1, str_tmp);
}
#endif

static const char *simdjson_get_error_msg(simdjson_encoder_error_code error_code) {
    switch(error_code) {
        case SIMDJSON_ERROR_NONE:
            return "No error";
        case SIMDJSON_ERROR_DEPTH:
            return "Maximum stack depth exceeded";
        case SIMDJSON_ERROR_STATE_MISMATCH:
            return "State mismatch (invalid or malformed JSON)";
        case SIMDJSON_ERROR_CTRL_CHAR:
            return "Control character error, possibly incorrectly encoded";
        case SIMDJSON_ERROR_SYNTAX:
            return "Syntax error";
        case SIMDJSON_ERROR_UTF8:
            return "Malformed UTF-8 characters, possibly incorrectly encoded";
        case SIMDJSON_ERROR_RECURSION:
            return "Recursion detected";
        case SIMDJSON_ERROR_INF_OR_NAN:
            return "Inf and NaN cannot be JSON encoded";
        case SIMDJSON_ERROR_UNSUPPORTED_TYPE:
            return "Type is not supported";
        case SIMDJSON_ERROR_INVALID_PROPERTY_NAME:
            return "The decoded property name is invalid";
        case SIMDJSON_ERROR_UTF16:
            return "Single unpaired UTF-16 surrogate in unicode escape";
        case SIMDJSON_ERROR_NON_BACKED_ENUM:
            return "Non-backed enums have no default serialization";
        case SIMDJSON_ERROR_STREAM_WRITE:
            return "Stream write error";
        default:
            return "Unknown error";
    }
}

static zend_always_inline bool simdjson_validate_encode_depth(const zend_long depth, const int arg_num) {
    if (UNEXPECTED(depth <= 0)) {
        zend_argument_value_error(arg_num, "must be greater than 0");
        return false;
    }

    if (UNEXPECTED(depth > INT_MAX)) {
        zend_argument_value_error(arg_num, "must be less than %d", INT_MAX);
        return false;
    }

    return true;
}

#if PHP_VERSION_ID >= 80200
static zend_string* simdjson_encode_long(zend_long value) {
    zend_string* str = zend_string_alloc(strlen("-9223372036854775807"), 0);
    char *end = simdjson_write_int_jeaiii(ZSTR_VAL(str), value);
    ZSTR_LEN(str) = end - ZSTR_VAL(str);
    ZSTR_VAL(str)[ZSTR_LEN(str)] = '\0';
    return str;
}

/** For simple types we can just return direct interned string without allocating new strings or for integers we can write to fixed size buffer */
static zend_always_inline bool simdjson_encode_simple(const zval *parameter, zval *return_value) {
    switch (Z_TYPE_P(parameter)) {
        case IS_NULL:
            RETVAL_INTERNED_STR(ZSTR_KNOWN(ZEND_STR_NULL_LOWERCASE));
            return true;

        case IS_TRUE:
            RETVAL_INTERNED_STR(ZSTR_KNOWN(ZEND_STR_TRUE));
            return true;

        case IS_FALSE:
            RETVAL_INTERNED_STR(ZSTR_KNOWN(ZEND_STR_FALSE));
            return true;

        case IS_LONG:
            if (Z_LVAL_P(parameter) >= 0 && Z_LVAL_P(parameter) < 10) {
                RETVAL_INTERNED_STR(ZSTR_CHAR((unsigned char) '0' + Z_LVAL_P(parameter)));
                return true;
            }
            RETVAL_NEW_STR(simdjson_encode_long(Z_LVAL_P(parameter)));
            return true;

        case IS_ARRAY:
            if (zend_hash_num_elements(Z_ARRVAL_P(parameter)) == 0) {
                RETVAL_INTERNED_STR(simdjson_json_empty_array);
                return true;
            }
            break;
    }

    return false;
}
#endif // PHP_VERSION_ID >= 80200

PHP_FUNCTION(simdjson_encode) {
    zval *parameter;
    simdjson_encoder encoder = {0};
    smart_str buf = {0};
    zend_long options = 0;
    zend_long depth = 512;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_ZVAL(parameter)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG(options)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_encode_depth(depth, 3)) {
        RETURN_THROWS();
    }

#if PHP_VERSION_ID >= 80200
    if (!(options & SIMDJSON_APPEND_NEWLINE) && simdjson_encode_simple(parameter, return_value)) {
        return;
    }
#endif

    encoder.max_depth = (int)depth;
    encoder.options = (int)options;
    // Allocate output buffer to smallest size, so we remove checks if buffer was allocated in simdjson_encode_zval method
    simdjson_smart_str_init(&buf);
    simdjson_encode_zval(&buf, parameter, &encoder);

    if (UNEXPECTED(encoder.error_code != SIMDJSON_ERROR_NONE)) {
        efree(buf.s);
        zend_throw_exception(simdjson_encoder_exception_ce, simdjson_get_error_msg(encoder.error_code), encoder.error_code);
        RETURN_THROWS();
    }

    if (options & SIMDJSON_APPEND_NEWLINE) {
        simdjson_smart_str_appendc(&buf, '\n');
    }

    zend_string* json = simdjson_smart_str_extract(&buf);
    GC_ADD_FLAGS(json, IS_STR_VALID_UTF8); // constructed json is always valid UTF8 string
    RETURN_NEW_STR(json);
}

PHP_FUNCTION(simdjson_encode_to_stream) {
    zval *parameter;
    simdjson_encoder encoder = {0};
    smart_str buf = {0};
    zend_long options = 0;
    zend_long depth = 512;
    php_stream *stream;

    ZEND_PARSE_PARAMETERS_START(2, 4)
        Z_PARAM_ZVAL(parameter)
        SIMDJSON_PARAM_STREAM(stream)
        Z_PARAM_OPTIONAL
        Z_PARAM_LONG(options)
        Z_PARAM_LONG(depth)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_encode_depth(depth, 4)) {
        RETURN_THROWS();
    }

    encoder.max_depth = (int)depth;
    encoder.options = (int)options;
    encoder.stream = stream;

    // Allocate output buffer to smallest size, so we remove checks if buffer was allocated in simdjson_encode_zval method
    simdjson_smart_str_init(&buf);
    if (simdjson_encode_zval(&buf, parameter, &encoder) == SUCCESS) {
        if (options & SIMDJSON_APPEND_NEWLINE) {
            simdjson_smart_str_appendc(&buf, '\n');
        }

        simdjson_encode_write_stream(&buf, &encoder); // write rest
    }
    efree(buf.s);

    if (UNEXPECTED(encoder.error_code != SIMDJSON_ERROR_NONE)) {
        zend_throw_exception(simdjson_encoder_exception_ce, simdjson_get_error_msg(encoder.error_code), encoder.error_code);
        RETURN_THROWS();
    }

    RETURN_TRUE;
}

static zend_string* simdjson_base64_encode(const zend_string *binary_string, bool url) {
    auto options = url ? simdutf::base64_url : simdutf::base64_default;
    size_t encoded_length = simdutf::base64_length_from_binary(ZSTR_LEN(binary_string), options);
    zend_string *result = zend_string_alloc(encoded_length, 0);
    simdutf::binary_to_base64(ZSTR_VAL(binary_string), ZSTR_LEN(binary_string), ZSTR_VAL(result), options);
    ZSTR_VAL(result)[encoded_length] = '\0';
    GC_ADD_FLAGS(result, IS_STR_VALID_UTF8); // base64 encoded string must be always valid UTF-8 string
    return result;
}

static zend_always_inline size_t simdjson_base64_decoded_length(size_t input_length) {
    return (input_length * 3 + 3) / 4;
}

static zend_string* simdjson_base64_decode(const zend_string *string, bool strict, bool url) {
    // Allocate maximum size that can be converted from base64 to binary string, we will set real length later
    zend_string *output_string = zend_string_alloc(simdjson_base64_decoded_length(ZSTR_LEN(string)), 0);

    auto last_chunk_handling = strict ? simdutf::last_chunk_handling_options::strict : simdutf::last_chunk_handling_options::loose;
    auto options = url ? simdutf::base64_url : simdutf::base64_default;
    simdutf::result result = simdutf::base64_to_binary(ZSTR_VAL(string), ZSTR_LEN(string), ZSTR_VAL(output_string), options, last_chunk_handling);

    if (UNEXPECTED(result.error != simdutf::error_code::SUCCESS)) {
        zend_string_efree(output_string);
        return NULL;
    }

    ZSTR_LEN(output_string) = result.count;
    ZSTR_VAL(output_string)[result.count] = '\0';
    return output_string;
}

PHP_METHOD(SimdJsonBase64Encode, __construct) {
    zend_string *binary_string = NULL;
    bool base64_url = false;

    ZEND_PARSE_PARAMETERS_START(1, 2)
        Z_PARAM_STR(binary_string)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(base64_url)
    ZEND_PARSE_PARAMETERS_END();

    ZVAL_STR_COPY(OBJ_PROP_NUM(Z_OBJ_P(ZEND_THIS), 0), binary_string);
    ZVAL_BOOL(OBJ_PROP_NUM(Z_OBJ_P(ZEND_THIS), 1), base64_url);
}

PHP_METHOD(SimdJsonBase64Encode, jsonSerialize) {
    ZEND_PARSE_PARAMETERS_NONE();

    zend_string *binary_string = Z_STR_P(OBJ_PROP_NUM(Z_OBJ_P(ZEND_THIS), 0));
    bool base64_url = Z_TYPE_INFO_P(OBJ_PROP_NUM(Z_OBJ_P(ZEND_THIS), 1)) == IS_TRUE;

    zend_string *output_string = simdjson_base64_encode(binary_string, base64_url);
    RETURN_NEW_STR(output_string);
}

PHP_FUNCTION(simdjson_base64_encode) {
    zend_string *str;
    bool url = false;
    zend_long line_length = 0;
    zend_string *output_string;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_STR(str)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(url)
        Z_PARAM_LONG(line_length)
    ZEND_PARSE_PARAMETERS_END();

    if (UNEXPECTED(line_length != 0)) {
        if (line_length < 0) {
            zend_argument_value_error(3, "must be greater than or equal to 0");
            RETURN_THROWS();
        }

        auto options = url ? simdutf::base64_url : simdutf::base64_default;
        size_t encoded_length = simdutf::base64_length_from_binary_with_lines(ZSTR_LEN(str), options, line_length);
        output_string = zend_string_alloc(encoded_length, 0);
        simdutf::binary_to_base64_with_lines(ZSTR_VAL(str), ZSTR_LEN(str), ZSTR_VAL(output_string), line_length, options);
        ZSTR_VAL(output_string)[encoded_length] = '\0';
        GC_ADD_FLAGS(output_string, IS_STR_VALID_UTF8); // base64 encoded string must be always valid UTF-8 string
    } else {
        output_string = simdjson_base64_encode(str, url);
    }

    RETURN_NEW_STR(output_string);
}

#ifdef ZEND_FRAMELESS_FUNCTION
ZEND_FRAMELESS_FUNCTION(simdjson_base64_encode, 1)
{
    zval str_tmp;
    zend_string *str;

    Z_FLF_PARAM_STR(1, str, str_tmp);

    ZVAL_NEW_STR(return_value, simdjson_base64_encode(str, false));

flf_clean:
    Z_FLF_PARAM_FREE_STR(1, str_tmp);
}
#endif

PHP_FUNCTION(simdjson_base64_encode_from_stream) {
    php_stream *stream;
    bool url = false;
    zend_long line_length = 0;
    zend_string *output_string;
    char *str;
    size_t len = 0;
    size_t encoded_length = 0;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        SIMDJSON_PARAM_STREAM(stream)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(url)
        Z_PARAM_LONG(line_length)
    ZEND_PARSE_PARAMETERS_END();

    if (UNEXPECTED(line_length < 0)) {
        zend_argument_value_error(3, "must be greater than or equal than 0");
        RETURN_THROWS();
    }

    auto options = url ? simdutf::base64_url : simdutf::base64_default;

    php_stream_statbuf ssbuf;
    if (php_stream_stat(stream, &ssbuf) != 0 || ssbuf.sb.st_size < 0) {
        ssbuf.sb.st_size = 0;
    }

    simdjson_stream_mapping mapping;
    if (simdjson_stream_mmap(stream, ssbuf.sb.st_size, &mapping)) {
        len = mapping.len;
        const char *p = mapping.data;
        if (line_length) {
            encoded_length = simdutf::base64_length_from_binary_with_lines(len, options, line_length);
            output_string = zend_string_alloc(encoded_length, 0);
            simdutf::binary_to_base64_with_lines(p, len, ZSTR_VAL(output_string), line_length, options);
        } else {
            encoded_length = simdutf::base64_length_from_binary(len, options);
            output_string = zend_string_alloc(encoded_length, 0);
            simdutf::binary_to_base64(p, len, ZSTR_VAL(output_string), options);
        }
        simdjson_stream_mmap_unmap(&mapping);
    } else {
        if (UNEXPECTED((str = simdjson_stream_copy_to_mem<false>(stream, ssbuf.sb.st_size, &len)) == NULL)) {
            RETURN_EMPTY_STRING(); // return false?
        }

        if (line_length) {
            encoded_length = simdutf::base64_length_from_binary_with_lines(len, options, line_length);
            output_string = zend_string_alloc(encoded_length, 0);
            simdutf::binary_to_base64_with_lines(str, len, ZSTR_VAL(output_string), line_length, options);
        } else {
            encoded_length = simdutf::base64_length_from_binary(len, options);
            output_string = zend_string_alloc(encoded_length, 0);
            simdutf::binary_to_base64(str, len, ZSTR_VAL(output_string), options);
        }
        efree(str);
    }

    ZSTR_VAL(output_string)[encoded_length] = '\0';
    GC_ADD_FLAGS(output_string, IS_STR_VALID_UTF8); // base64 encoded string must be always valid UTF-8 string
    RETURN_NEW_STR(output_string);
}

PHP_FUNCTION(simdjson_base64_decode) {
    zend_string *str;
    bool strict = false;
    bool url = false;

    ZEND_PARSE_PARAMETERS_START(1, 3)
        Z_PARAM_STR(str)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(strict)
        Z_PARAM_BOOL(url)
    ZEND_PARSE_PARAMETERS_END();

    zend_string *output_string = simdjson_base64_decode(str, strict, url);
    if (UNEXPECTED(output_string == NULL)) {
        RETURN_FALSE;
    }

    RETURN_NEW_STR(output_string);
}

#ifdef ZEND_FRAMELESS_FUNCTION
ZEND_FRAMELESS_FUNCTION(simdjson_base64_decode, 1)
{
    zval str_tmp;
    zend_string *str, *output_string;

    Z_FLF_PARAM_STR(1, str, str_tmp);

    output_string = simdjson_base64_decode(str, false, false);
    if (UNEXPECTED(output_string == NULL)) {
        ZVAL_BOOL(return_value, false);
    } else {
        ZVAL_NEW_STR(return_value, output_string);
    }

flf_clean:
    Z_FLF_PARAM_FREE_STR(1, str_tmp);
}
#endif

/** {{{ PHP_GINIT_FUNCTION
*/
PHP_GINIT_FUNCTION (simdjson) {
#if defined(COMPILE_DL_SIMDJSON) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
}
/* }}} */

#define SIMDJSON_NEW_INTERNED_STRING(_dest, _string) do { \
    _dest = zend_string_init_interned(_string, strlen(_string), 1); \
    GC_ADD_FLAGS(_dest, IS_STR_VALID_UTF8); \
} while(0); \

#if PHP_VERSION_ID >= 80400
// For application/json content-type do not read request content to SG(request_info).request_body
// simdjson_decode_from_input can handle reading from SAPI more efficiently
// if simdjson_decode_from_input is not used, body will be read by in case it is really necessary
static SAPI_POST_READER_FUNC(simdjson_post_reader) {
    zend_long post_max_size = REQUEST_PARSE_BODY_OPTION_GET(post_max_size, SG(post_max_size));

    if (post_max_size > 0 && SG(request_info).content_length > post_max_size) {
        php_error_docref(NULL, E_WARNING, "POST Content-Length of " ZEND_LONG_FMT " bytes exceeds the limit of " ZEND_LONG_FMT " bytes",
                    SG(request_info).content_length, post_max_size);
    }
}

static SAPI_POST_HANDLER_FUNC(simdjson_post_handler) {
    // intentionally empty
}

static char json_content_type[] = "application/json";

static sapi_post_entry simdjson_post_entry = {
    json_content_type,
    sizeof(json_content_type) - 1,
    simdjson_post_reader,
    simdjson_post_handler
};
#endif

/*
 * SimdJsonDecodeIterator: a native Iterator backed by simdjson_decode_iterator_state,
 * lazily decoding one JSON document at a time from a concatenated/NDJSON-style string.
 */

static zend_class_entry *simdjson_decode_iterator_ce;
static zend_object_handlers simdjson_decode_iterator_handlers;

struct simdjson_decode_iterator_object {
    simdjson_decode_iterator_state *state;
    zval current;
    bool valid;
    zend_object std;
};

#define Z_SIMDJSON_DECODE_ITERATOR_P(zv) ZEND_CONTAINER_OF(Z_OBJ_P(zv), simdjson_decode_iterator_object, std)

static zend_object *simdjson_decode_iterator_create_object(zend_class_entry *ce) {
    simdjson_decode_iterator_object *intern = (simdjson_decode_iterator_object *) zend_object_alloc(sizeof(simdjson_decode_iterator_object), ce);

    zend_object_std_init(&intern->std, ce);
    object_properties_init(&intern->std, ce);

    intern->state = NULL;
    intern->valid = false;
    ZVAL_UNDEF(&intern->current);

    intern->std.handlers = &simdjson_decode_iterator_handlers;

    return &intern->std;
}

static void simdjson_decode_iterator_free_obj(zend_object *object) {
    simdjson_decode_iterator_object *intern = ZEND_CONTAINER_OF(object, simdjson_decode_iterator_object, std);

    simdjson_decode_iterator_free(intern->state);
    zval_ptr_dtor(&intern->current);

    zend_object_std_dtor(&intern->std);
}

// SimdJsonDecodeIterator has no userland properties, but it holds the currently-decoded document in
// intern->current. That document can point back at the iterator (for example through an object
// property), forming a reference cycle. Report intern->current (plus any standard properties) so
// gc_collect_cycles() can traverse and collect such cycles instead of leaking them until shutdown.
static HashTable *simdjson_decode_iterator_get_gc(zend_object *object, zval **table, int *n) {
    simdjson_decode_iterator_object *intern = ZEND_CONTAINER_OF(object, simdjson_decode_iterator_object, std);

    if (EXPECTED(Z_TYPE(intern->current) != IS_UNDEF)) {
        *table = &intern->current;
        *n = 1;
    } else {
        *table = NULL;
        *n = 0;
    }

    return object->properties;
}

// Advances the iterator, updating the cached current value/validity, and throws on error.
static void simdjson_decode_iterator_do_advance(simdjson_decode_iterator_object *intern) {
    // Decode the next document into a temporary first: simdjson_decode_iterator_advance() only runs
    // C code, so the stream position and the new value are fully settled before any userland code can
    // observe them. The previous document is released *after* the new one has been published (see
    // below) rather than before, because releasing it can run a userland __destruct handler.
    zval next;
    ZVAL_UNDEF(&next);

    simdjson_php_error_code error;
    bool valid = simdjson_decode_iterator_advance(intern->state, &next, &error);

    // Move the previous value out of the slot before it is destroyed, then publish the new state, and
    // only release the old value last. This ordering means intern->current never aliases a value that
    // is being freed, and never advertises one. Releasing the value first (while the slot still pointed
    // at it and intern->valid still held the previous true) breaks when the old document's destructor
    // re-enters the iterator (current()/next()): the re-entrant advance() would publish a fresh value
    // into the slot that this call then overwrote with ZVAL_UNDEF()/its own result without freeing it,
    // leaking that document, and a re-entrant current() would observe a document mid-destruction. With
    // the value detached first, a re-entrant call sees either the newly-published document or an
    // invalid, empty iterator, and every value is destroyed exactly once.
    zval previous;
    ZVAL_COPY_VALUE(&previous, &intern->current);

    if (EXPECTED(!error)) {
        ZVAL_COPY_VALUE(&intern->current, &next);
        intern->valid = valid;
    } else {
        ZVAL_UNDEF(&intern->current);
        intern->valid = false;
        zval_ptr_dtor(&next);
    }

    zval_ptr_dtor(&previous);

    if (UNEXPECTED(error)) {
        php_simdjson_throw_jsonexception(error);
    }
}

// Rewind shared by the Iterator::rewind() method and the native foreach handler below:
// only positioned on the first document of a never-advanced iterator, otherwise throws.
static void simdjson_decode_iterator_rewind_impl(simdjson_decode_iterator_object *intern) {
    if (UNEXPECTED(simdjson_decode_iterator_current_index(intern->state) >= 0)) {
        zend_throw_error(NULL, "Cannot rewind a SimdJsonDecodeIterator that has already been advanced");
        return;
    }

    simdjson_decode_iterator_do_advance(intern);
}

PHP_METHOD(SimdJsonDecodeIterator, rewind) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(ZEND_THIS);

    simdjson_decode_iterator_rewind_impl(intern);
    if (UNEXPECTED(EG(exception))) {
        RETURN_THROWS();
    }
}

PHP_METHOD(SimdJsonDecodeIterator, valid) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(ZEND_THIS);

    RETURN_BOOL(intern->valid);
}

PHP_METHOD(SimdJsonDecodeIterator, current) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(ZEND_THIS);

    if (intern->valid) {
        RETURN_COPY(&intern->current);
    }
    RETURN_NULL();
}

PHP_METHOD(SimdJsonDecodeIterator, key) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(ZEND_THIS);

    RETURN_LONG(simdjson_decode_iterator_current_index(intern->state));
}

PHP_METHOD(SimdJsonDecodeIterator, next) {
    if (zend_parse_parameters_none() == FAILURE) {
        RETURN_THROWS();
    }

    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(ZEND_THIS);

    simdjson_decode_iterator_do_advance(intern);
}

/*
 * Native foreach support: Zend drives these C handlers directly instead of calling the
 * userland Iterator methods through the generic call machinery (zend_call_function).
 * The methods remain for direct calls; both paths share the object's cached state.
 */
// Zend's shared iterator object handlers dispatch here for free_obj and GC. The engine
// efree()s the iterator block itself after this returns, so only release what the
// iterator owns.
static void simdjson_decode_iterator_iter_dtor(zend_object_iterator *iterator) {
    zval_ptr_dtor(&iterator->data);
    ZVAL_UNDEF(&iterator->data);
}

// The zend_object_iterator_funcs.valid return type changed from int to zend_result in PHP 8.4;
// match it per version, as C++ does not allow assigning a function with a different return type.
#if PHP_VERSION_ID >= 80400
static zend_result
#else
static int
#endif
simdjson_decode_iterator_iter_valid(zend_object_iterator *iterator) {
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(&iterator->data);

    return intern->valid ? SUCCESS : FAILURE;
}

// Feeds the decoded document to foreach without copying; callers ZVAL_COPY() it and the
// cached slot is only recycled (refcount-safe) on the next advance.
static zval *simdjson_decode_iterator_iter_get_current_data(zend_object_iterator *iterator) {
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(&iterator->data);

    return &intern->current;
}

static void simdjson_decode_iterator_iter_get_current_key(zend_object_iterator *iterator, zval *key) {
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(&iterator->data);

    ZVAL_LONG(key, simdjson_decode_iterator_current_index(intern->state));
}

static void simdjson_decode_iterator_iter_move_forward(zend_object_iterator *iterator) {
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(&iterator->data);

    simdjson_decode_iterator_do_advance(intern);
}

static void simdjson_decode_iterator_iter_rewind(zend_object_iterator *iterator) {
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(&iterator->data);

    simdjson_decode_iterator_rewind_impl(intern);
}

// The data reference must be reported: a userland wrapper (an IteratorIterator, or a
// suspended generator's foreach slot) holds this iterator and can take part in a
// collectable cycle through a decoded document that points back at the wrapper.
static HashTable *simdjson_decode_iterator_iter_get_gc(zend_object_iterator *iterator, zval **table, int *n) {
    *table = &iterator->data;
    *n = 1;
    return NULL;
}

static const zend_object_iterator_funcs simdjson_decode_iterator_iterator_funcs = {
    simdjson_decode_iterator_iter_dtor,
    simdjson_decode_iterator_iter_valid,
    simdjson_decode_iterator_iter_get_current_data,
    simdjson_decode_iterator_iter_get_current_key,
    simdjson_decode_iterator_iter_move_forward,
    simdjson_decode_iterator_iter_rewind,
    NULL, // invalidate_current
    simdjson_decode_iterator_iter_get_gc,
};

static zend_object_iterator *simdjson_decode_iterator_get_iterator(zend_class_entry *ce, zval *object, int by_ref) {
    if (UNEXPECTED(by_ref)) {
        zend_throw_error(NULL, "An iterator cannot be used with foreach by reference");
        return NULL;
    }

    // The iterator object belongs to Zend's internal iterator wrapper class (no properties),
    // so a plain zeroed block is exactly what zend_object_alloc() would hand out and what the
    // engine efree()s on release. zend_iterator_init() must run last: it installs the ce and
    // the std handlers that zend_iterator_unwrap() matches for, so nothing may touch std after.
    zend_object_iterator *iterator = (zend_object_iterator *) ecalloc(1, sizeof(zend_object_iterator));

    ZVAL_COPY(&iterator->data, object);
    iterator->funcs = &simdjson_decode_iterator_iterator_funcs;

    zend_iterator_init(iterator);

    return iterator;
}

PHP_FUNCTION(simdjson_decode_many) {
    zend_string *json = NULL;
    zend_bool associative = 0;
    zend_long depth = SIMDJSON_PARSE_DEFAULT_DEPTH;
    zend_long batch_size = 0;

    ZEND_PARSE_PARAMETERS_START(1, 4)
        Z_PARAM_STR(json)
        Z_PARAM_OPTIONAL
        Z_PARAM_BOOL(associative)
        Z_PARAM_LONG(depth)
        Z_PARAM_LONG(batch_size)
    ZEND_PARSE_PARAMETERS_END();

    if (!simdjson_validate_depth(depth, 3)) {
        RETURN_THROWS();
    }

    if (UNEXPECTED(batch_size < 0)) {
        zend_argument_value_error(4, "must be greater than or equal to 0");
        RETURN_THROWS();
    }

    simdjson_php_error_code error;
    simdjson_decode_iterator_state *state = simdjson_decode_iterator_create(json, associative, depth, batch_size, &error);
    if (UNEXPECTED(state == NULL)) {
        php_simdjson_throw_jsonexception(error);
        RETURN_THROWS();
    }

    object_init_ex(return_value, simdjson_decode_iterator_ce);
    simdjson_decode_iterator_object *intern = Z_SIMDJSON_DECODE_ITERATOR_P(return_value);
    intern->state = state;
}

/** {{{ PHP_MINIT_FUNCTION
*/
PHP_MINIT_FUNCTION (simdjson) {
    le_simdjson_parser = zend_register_list_destructors_ex(
        simdjson_parser_dtor, NULL, "simdjson parser", module_number);
    if (le_simdjson_parser == FAILURE) {
        return FAILURE;
    }
    le_simdjson_mapping = zend_register_list_destructors_ex(
        simdjson_mapping_dtor, NULL, "simdjson mmap", module_number);
    if (le_simdjson_mapping == FAILURE) {
        return FAILURE;
    }

#if PHP_VERSION_ID >= 80200
    SIMDJSON_NEW_INTERNED_STRING(simdjson_json_empty_array, "[]");
#endif
    SIMDJSON_NEW_INTERNED_STRING(simdjson_json_serialize, "jsonserialize");

    auto simdjson_exception_ce = register_class_SimdJsonException(spl_ce_RuntimeException);
	simdjson_decoder_exception_ce = register_class_SimdJsonDecoderException(simdjson_exception_ce);
	simdjson_encoder_exception_ce = register_class_SimdJsonEncoderException(simdjson_exception_ce);

	simdjson_base64_encode_ce = register_class_SimdJsonBase64Encode(php_json_serializable_ce);

    simdjson_decode_iterator_ce = register_class_SimdJsonDecodeIterator(zend_ce_iterator);
    simdjson_decode_iterator_ce->create_object = simdjson_decode_iterator_create_object;
    simdjson_decode_iterator_ce->get_iterator = simdjson_decode_iterator_get_iterator;
    memcpy(&simdjson_decode_iterator_handlers, &std_object_handlers, sizeof(zend_object_handlers));
    simdjson_decode_iterator_handlers.offset = offsetof(simdjson_decode_iterator_object, std);
    simdjson_decode_iterator_handlers.free_obj = simdjson_decode_iterator_free_obj;
    simdjson_decode_iterator_handlers.get_gc = simdjson_decode_iterator_get_gc;

    register_simdjson_symbols(0);

#if PHP_VERSION_ID >= 80400
    if (sapi_register_post_entry(&simdjson_post_entry) == FAILURE) {
        return FAILURE;
    }
#endif

    return SUCCESS;
}
/* }}} */

/** {{{ PHP_MSHUTDOWN_FUNCTION
*/
PHP_MSHUTDOWN_FUNCTION (simdjson) {
#if PHP_VERSION_ID >= 80400
    sapi_unregister_post_entry(&simdjson_post_entry);
#endif
    return SUCCESS;
}
/* }}} */

/** {{{ PHP_RINIT_FUNCTION
*/
PHP_RINIT_FUNCTION (simdjson) {
    SIMDJSON_G(parser) = NULL;
    return SUCCESS;
}
/* }}} */

/** {{{ PHP_RSHUTDOWN_FUNCTION
*/
PHP_RSHUTDOWN_FUNCTION (simdjson) {
    simdjson_php_parser *parser = SIMDJSON_G(parser);
    if (parser != NULL) {
        php_simdjson_free_parser(parser);
        SIMDJSON_G(parser) = NULL;
    }
    return SUCCESS;
}
/* }}} */

/** {{{ PHP_MINFO_FUNCTION
*/
PHP_MINFO_FUNCTION (simdjson) {
    php_info_print_table_start();

    php_info_print_table_row(2, "simdjson support", "enabled");
    php_info_print_table_row(2, "Version", PHP_SIMDJSON_VERSION);
    php_info_print_table_row(2, "Support", SIMDJSON_SUPPORT_URL);
    php_info_print_table_row(2, "simdjson library version", SIMDJSON_VERSION);
    php_info_print_table_row(2, "simdutf library version", SIMDUTF_VERSION);
    php_info_print_table_row(2, "Decoder implementation", simdjson::get_active_implementation()->description().c_str());
    php_info_print_table_row(2, "Encoder implementation", simdjson_encode_implementation());

    php_info_print_table_end();
}
/* }}} */

/** {{{ module depends
 */
zend_module_dep simdjson_deps[] = {
    {NULL, NULL, NULL}
};
/* }}} */

/** {{{ simdjson_module_entry
*/
zend_module_entry simdjson_module_entry = {
    STANDARD_MODULE_HEADER_EX, NULL,
    simdjson_deps,
    "simdjson",
    ext_functions,
    PHP_MINIT(simdjson),
    PHP_MSHUTDOWN(simdjson),
    PHP_RINIT(simdjson),
    PHP_RSHUTDOWN(simdjson),
    PHP_MINFO(simdjson),
    PHP_SIMDJSON_VERSION,
    PHP_MODULE_GLOBALS(simdjson),
    PHP_GINIT(simdjson),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};
/* }}} */

/** {{{ DL support
 */
#ifdef COMPILE_DL_SIMDJSON
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE();
#endif

ZEND_GET_MODULE(simdjson)
#endif
/* }}} */
