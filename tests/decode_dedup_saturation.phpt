--TEST--
simdjson dedup cache still shares already cached keys once it is full
--SKIPIF--
<?php
if (PHP_VERSION_ID < 80200) echo "skip deduplication is supported since PHP 8.2\n";
?>
--FILE--
<?php
// Each object starts with key_shared (cached), then 300 filler keys saturate the cache
// (only 256 unique keys fit). key_shared keeps occurring in every following object, the
// trailing filler keys are never cached and must not be shared between objects.
$filler = [];
for ($i = 0; $i < 300; $i++) {
    $filler[] = sprintf('"fill_%03d":%d', $i, $i);
}
$object = '{"key_shared":"s",' . implode(',', $filler) . '}';
$json = '[' . implode(',', array_fill(0, 12, $object)) . ']';

$decoded = simdjson_decode($json, true);
var_dump(count($decoded), count($decoded[0]), $decoded[0]['key_shared'], $decoded[11]['fill_299']);

// The cache has been full since the first object, yet key_shared must still be one
// shared string: cache + 12 arrays + temporary = 14. If lookup were skipped once the
// cache is full, this would drop to 2 (a separate string per object).
debug_zval_dump(array_key_first($decoded[0]));
debug_zval_dump(array_key_first($decoded[11]));
// fill_299 was only seen after the cache filled: never cached, not shared: array + temporary = 2
debug_zval_dump(array_key_last($decoded[0]));
?>
--EXPECT--
int(12)
int(301)
string(1) "s"
int(299)
string(10) "key_shared" refcount(14)
string(10) "key_shared" refcount(14)
string(8) "fill_299" refcount(2)
