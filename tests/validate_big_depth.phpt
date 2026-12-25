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
// Tiny document at pathological depth: the clamp must shrink the request
// to the threshold before set_max_depth() touches depth-proportional
// memory, and the verdict must not change.
var_dump(simdjson_validate('[1]', 1 << 27));
var_dump(simdjson_validate('{"a":1}', 1 << 27));
// Malformed input still fails cleanly at pathological depth: a parse
// error, not an allocation failure dressed up as one.
var_dump(simdjson_validate('{"a"', 1 << 27));
var_dump(simdjson_validate('tru', 1 << 27));
var_dump(simdjson_is_valid('[1]', 1 << 27));
// The reused parser kept the clamped depth; a later exact (smaller) depth
// request must still bind. '[[1]]' nests two non-empty container levels,
// which needs depth 3.
var_dump(simdjson_validate('[[1]]', 3));
var_dump(simdjson_validate('[[1]]', 2));
var_dump(simdjson_decode('[1]', true, 1 << 27));
// key_exists()/key_count() ride the on-demand parser at its default depth,
// unaffected by all of the above.
var_dump(simdjson_key_count('[[1,2]]', '/0'));
// Resource bound: set_max_depth() maps stage-2 stacks proportional to the
// requested depth (~9 B per unit). Unclamped, the request below would map
// ~2.2 GB into the address space - visible in VmSize even where memory
// overcommit means the pages are never touched - while clamped it maps
// ~1 MB. Where /proc/self/status is unavailable the reader returns zero
// and the check is a no-op, leaving the verdicts above as the coverage.
$vmSizeKb = static function (): int {
    if (PHP_OS_FAMILY !== 'Linux') {
        return 0;
    }
    $status = @file('/proc/self/status');
    if ($status === false) {
        return 0;
    }
    foreach ($status as $line) {
        if (str_starts_with($line, 'VmSize:')) {
            return (int) trim(substr($line, strlen('VmSize:')));
        }
    }
    return 0;
};
// The parser that served the calls above retains the stage-2 stacks its
// last request allocated, and re-requesting the same depth would keep
// them, hiding the cost of a regression. Free it so the parse below must
// allocate its own stacks.
simdjson_cleanup();
$before = $vmSizeKb();
var_dump(simdjson_validate('[1]', 1 << 27));
// Negative bound: a fresh parser with a clamped depth grows the address
// space by far less than 64 MB; a clamp regression would map gigabytes.
var_dump(($vmSizeKb() - $before) < 65536);
?>
--EXPECT--
bool(true)
bool(true)
bool(false)
bool(true)
bool(false)
bool(true)
bool(false)
bool(true)
bool(true)
bool(false)
bool(false)
bool(true)
bool(true)
bool(false)
array(1) {
  [0]=>
  int(1)
}
int(2)
bool(true)
bool(true)
