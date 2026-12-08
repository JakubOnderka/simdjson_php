--TEST--
simdjson_decode: numeric and string key hash collision
--SKIPIF--
<?php
if (!function_exists('simdjson_decode')) {
    die('skip simdjson extension not loaded');
}
if (PHP_VERSION_ID < 80200 || PHP_INT_SIZE != 8) {
    die('skip requires 64-bit PHP 8.2+');
}
?>
--FILE--
<?php

/*
 * Zend uses DJBX33A with the high bit set.
 *
 * Hash of "abc" before setting the high bit:
 * 193485963
 *
 * The corresponding signed integer key is:
 * PHP_INT_MIN + 193485963
 */

$numericKey = (string) (PHP_INT_MIN + 193485963);

$json = sprintf(
    '{"%s":1,"abc":2}',
    $numericKey
);

$result = simdjson_decode($json, true);

var_dump(count($result) === 2);
var_dump($result[(int) $numericKey] === 1);
var_dump($result['abc'] === 2);

/*
 * Verify that updating the string key still works.
 */
$json = sprintf(
    '{"%s":1,"abc":2,"abc":3}',
    $numericKey
);

$result = simdjson_decode($json, true);

var_dump(count($result) === 2);
var_dump($result[(int) $numericKey] === 1);
var_dump($result['abc'] === 3);

?>
--EXPECT--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
