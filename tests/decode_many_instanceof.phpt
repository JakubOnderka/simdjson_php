--TEST--
simdjson_decode_many returns an Iterator implementation
--FILE--
<?php
$it = simdjson_decode_many('1');
var_dump($it instanceof Iterator);
var_dump($it instanceof SimdJsonDecodeIterator);

?>
--EXPECT--
bool(true)
bool(true)
