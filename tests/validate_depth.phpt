--TEST--
simdjson_validate() depth limit matches simdjson_decode()
--FILE--
<?php
/*
 * Depth semantics: a non-empty array/object adds one level, empty containers
 * do not count. simdjson_validate() must return exactly whether
 * simdjson_decode() accepts the document at the given depth.
 */
foreach (['[0]', '[[]]', '{"a":0}', '[[[1]]]', '[[{}]]', '["x"]'] as $json) {
    for ($depth = 1; $depth <= 4; $depth++) {
        $v = simdjson_validate($json, $depth);
        try {
            simdjson_decode($json, false, $depth);
            $d = true;
        } catch (RuntimeException $e) {
            $d = false;
        }
        printf("%-8s depth=%d validate=%s decode=%s%s\n", $json, $depth, var_export($v, true), var_export($d, true), $v === $d ? '' : ' MISMATCH');
    }
}
?>
--EXPECT--
[0]      depth=1 validate=false decode=false
[0]      depth=2 validate=true decode=true
[0]      depth=3 validate=true decode=true
[0]      depth=4 validate=true decode=true
[[]]     depth=1 validate=false decode=false
[[]]     depth=2 validate=true decode=true
[[]]     depth=3 validate=true decode=true
[[]]     depth=4 validate=true decode=true
{"a":0}  depth=1 validate=false decode=false
{"a":0}  depth=2 validate=true decode=true
{"a":0}  depth=3 validate=true decode=true
{"a":0}  depth=4 validate=true decode=true
[[[1]]]  depth=1 validate=false decode=false
[[[1]]]  depth=2 validate=false decode=false
[[[1]]]  depth=3 validate=false decode=false
[[[1]]]  depth=4 validate=true decode=true
[[{}]]   depth=1 validate=false decode=false
[[{}]]   depth=2 validate=false decode=false
[[{}]]   depth=3 validate=true decode=true
[[{}]]   depth=4 validate=true decode=true
["x"]    depth=1 validate=false decode=false
["x"]    depth=2 validate=true decode=true
["x"]    depth=3 validate=true decode=true
["x"]    depth=4 validate=true decode=true
