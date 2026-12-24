--TEST--
Test simdjson_encode() function with negative keys
--FILE--
<?php
echo simdjson_encode([-5 => 1, -1 => "x", "a" => [-7 => true]]);
?>
--EXPECT--
{"-5":1,"-1":"x","a":{"-7":true}}