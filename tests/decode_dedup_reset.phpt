--TEST--
simdjson dedup cache reset keeps keys of live decode results alive
--SKIPIF--
<?php
if (PHP_VERSION_ID < 80200) echo "skip deduplication is supported since PHP 8.2\n";
?>
--FILE--
<?php
function doc(int $n, string $prefix): string {
    $parts = [];
    for ($i = 0; $i < $n; $i++) {
        $parts[] = sprintf('{"%s%d":%d}', $prefix, $i, $i);
    }
    return '[' . implode(',', $parts) . ']';
}

// 1) Below the reset threshold the cache survives across decode calls: $b shares the
//    key strings allocated while decoding $a.
$a = simdjson_decode(doc(64, 'alpha_'), true);
$b = simdjson_decode(doc(64, 'alpha_'), true);
debug_zval_dump(array_key_first($a[0])); // cache + $a + $b + temporary = 4

// 2) More keys than the reset threshold (64 + 180 unique keys, cache still not full)
$c = simdjson_decode(doc(180, 'gamma_'), true);
debug_zval_dump(array_key_first($a[0])); // unchanged: 4
debug_zval_dump(array_key_first($c[0])); // cache + $c + temporary = 3

// 3) Entering this decode resets the cache (244 > 128), dropping the cache's references
//    to all strings allocated from $a, $b and $c, which are still alive.
$d = simdjson_decode('{"alpha_0":"first","omega_1":"second"}', true);
debug_zval_dump(array_key_first($a[0])); // $a + $b + temporary = 3, string must stay alive
debug_zval_dump(array_key_first($c[0])); // $c + temporary = 2
debug_zval_dump(array_key_first($d));    // cache miss after reset -> new string: cache + $d + temporary = 3
var_dump($a[0], $c[179], $d);

// 4) Drop the arrays whose key strings survived only through the reset cache:
//    their last references are released now, everything still alive stays valid.
unset($a, $b);
var_dump($c[0], count($c));

// 5) Object (non-associative) keys must survive a cache reset as well.
$o1 = simdjson_decode(doc(150, 'beta_'));
$o2 = simdjson_decode('{"beta_0": true, "zeta_key": true}'); // resets the cache on entry
var_dump($o1[0], $o1[149], $o2);
?>
--EXPECTF--
string(7) "alpha_0" refcount(4)
string(7) "alpha_0" refcount(4)
string(7) "gamma_0" refcount(3)
string(7) "alpha_0" refcount(3)
string(7) "gamma_0" refcount(2)
string(7) "alpha_0" refcount(3)
array(1) {
  ["alpha_0"]=>
  int(0)
}
array(1) {
  ["gamma_179"]=>
  int(179)
}
array(2) {
  ["alpha_0"]=>
  string(5) "first"
  ["omega_1"]=>
  string(6) "second"
}
array(1) {
  ["gamma_0"]=>
  int(0)
}
int(180)
object(stdClass)#%d (1) {
  ["beta_0"]=>
  int(0)
}
object(stdClass)#%d (1) {
  ["beta_149"]=>
  int(149)
}
object(stdClass)#%d (2) {
  ["beta_0"]=>
  bool(true)
  ["zeta_key"]=>
  bool(true)
}
