--TEST--
simdjson_decode_many uses smaller depth than max_depth when safe to do so
--DESCRIPTION--
The iterator clamps an excessive depth request to a behaviorally equivalent value before
allocating parser stage 2 stacks (9 bytes per depth unit), the same reduction simdjson_decode
applies. This must not change any parse outcome: small documents at huge depths parse, and
deeply nested truncated documents still fail exactly as they did at the requested depth.
--FILE--
<?php
declare(strict_types=1);
ini_set('error_reporting', (string)E_ALL);
ini_set('display_errors', 'stderr');

// This should only be allocating a few megabytes of memory, not gigabytes,
// due to internally choosing a smaller depth that behaves equivalently for excessively large requested depths.
foreach ([1024, 1 << 27] as $depth) {
    echo "Test depth=$depth:\n";
    foreach (simdjson_decode_many('{"a":[]}', true, $depth) as $v) {
        var_dump($v);
    }
    try {
        foreach (simdjson_decode_many(str_repeat('[', 200000) . str_repeat(']', 199999), true, $depth) as $v) {
            echo "should be invalid\n";
        }
    } catch (Exception $e) {
        printf("Caught %s: %s\n", get_class($e), $e->getMessage());
    }
}
?>
--EXPECT--
Test depth=1024:
array(1) {
  ["a"]=>
  array(0) {
  }
}
Caught SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
Test depth=134217728:
array(1) {
  ["a"]=>
  array(0) {
  }
}
Caught SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
