--TEST--
mmap decoding provides readable padding for page-aligned input
--FILE--
<?php
$size = 2 * 1024 * 1024;
$stream = tmpfile();
fwrite($stream, '"' . str_repeat('a', $size - 2) . '"');
fseek($stream, 0);

$result = simdjson_decode_from_stream($stream);
var_dump(strlen($result));
var_dump(ftell($stream));
?>
--EXPECT--
int(2097150)
int(2097152)
