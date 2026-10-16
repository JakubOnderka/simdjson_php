--TEST--
simdjson_decode_iterate preserves empty container types in both decoding modes
--FILE--
<?php
$json = "[]\n{}\n[[],{}]\n{\"a\":[],\"b\":{}}\n";

foreach ([true, false] as $associative) {
    foreach (simdjson_decode_iterate($json, $associative) as $value) {
        echo json_encode($value), "\n";
    }
    echo "---\n";
}
?>
--EXPECT--
[]
[]
[[],[]]
{"a":[],"b":[]}
---
[]
{}
[[],{}]
{"a":[],"b":{}}
---
