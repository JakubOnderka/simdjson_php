--TEST--
simdjson_decode_iterate native foreach handlers: keys, by-reference rejection, reuse and second foreach
--FILE--
<?php
$ndjson = '{"a":1}' . "\n" . '{"a":2}' . "\n" . '{"a":3}';

// foreach with keys goes through the native get_current_key/get_current_data handlers
foreach (simdjson_decode_iterate($ndjson, true) as $index => $value) {
    var_dump($index, $value);
}

// iterator_to_array and iterator_count also drive the native handlers
var_dump(iterator_count(simdjson_decode_iterate($ndjson, true)));
var_dump(array_map(fn($d) => $d['a'], iterator_to_array(simdjson_decode_iterate($ndjson, true))));

// A second foreach must hit the native rewind handler and throw the same error
$it = simdjson_decode_iterate($ndjson, true);
foreach ($it as $v) {
    break;
}
try {
    foreach ($it as $v) {
        // not reached
    }
    echo "no exception thrown\n";
} catch (\Error $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}

// foreach by reference is rejected, same as for plain Iterator implementations
try {
    foreach (simdjson_decode_iterate($ndjson) as &$v) {
    }
} catch (\Throwable $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}

// break mid-stream releases the iterator; the decoded value stays alive independently
$value = null;
foreach (simdjson_decode_iterate('{"a":{"b":"x"}}', true) as $v) {
    $value = $v;
    break;
}
gc_collect_cycles();
var_dump($value);

// exceptions thrown mid-foreach propagate out of the native move_forward handler
$it = simdjson_decode_iterate("{\"a\":1}\n{invalid}\n{\"b\":2}", true);
try {
    foreach ($it as $v) {
        var_dump($v);
    }
    echo "no exception thrown\n";
} catch (\RuntimeException $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}
var_dump($it->valid());

// a truncated final document is now reported as invalid input (it used to end iteration silently)
try {
    foreach (simdjson_decode_iterate("{\"a\":1}\n{\"broken", true) as $v) {
        var_dump($v);
    }
    echo "no exception thrown\n";
} catch (\RuntimeException $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}
?>
--EXPECT--
int(0)
array(1) {
  ["a"]=>
  int(1)
}
int(1)
array(1) {
  ["a"]=>
  int(2)
}
int(2)
array(1) {
  ["a"]=>
  int(3)
}
int(3)
array(3) {
  [0]=>
  int(1)
  [1]=>
  int(2)
  [2]=>
  int(3)
}
Error: Cannot rewind a SimdJsonDecodeIterator that has already been advanced
Error: An iterator cannot be used with foreach by reference
array(1) {
  ["a"]=>
  array(1) {
    ["b"]=>
    string(1) "x"
  }
}
array(1) {
  ["a"]=>
  int(1)
}
SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
bool(false)
array(1) {
  ["a"]=>
  int(1)
}
SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
