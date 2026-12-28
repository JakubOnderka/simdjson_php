--TEST--
simdjson_validate() clamps pathologically large depths (like simdjson_decode)
--FILE--
<?php
/*
 * A depth request larger than the document can nest is clamped instead of
 * allocating depth-proportional buffers (~9 bytes per depth unit). The verdict
 * must be unchanged. Note the innermost array is empty and empty containers
 * do not count, so the effective nesting of the document below is 199999:
 * depth=200000 accepts, depth=199999 rejects.
 */
$deep = str_repeat('[', 200000) . str_repeat(']', 200000);
var_dump(simdjson_validate($deep, 200001));
var_dump(simdjson_validate($deep, 200000));
var_dump(simdjson_validate($deep, 199999));
var_dump(simdjson_validate($deep, 2147483647));
// Unclosed brackets: invalid regardless of depth.
var_dump(simdjson_validate(str_repeat('[', 200000) . str_repeat(']', 199999), 5000));
// Deep object form through simdjson_is_valid() as well.
$deepObj = str_repeat('{"a":', 3000) . '1' . str_repeat('}', 3000);
var_dump(simdjson_is_valid($deepObj, 3001));
var_dump(simdjson_is_valid($deepObj, 3000));
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(true)
bool(false)
bool(true)
bool(false)
