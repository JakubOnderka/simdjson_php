--TEST--
mmap stream operations leave the stream at the end of the input
--FILE--
<?php
$jsonStream = tmpfile();
fwrite($jsonStream, '"' . str_repeat('a', 2 * 1024 * 1024) . '"');
fseek($jsonStream, 0);
simdjson_decode_from_stream($jsonStream);
var_dump(ftell($jsonStream));

$binaryStream = tmpfile();
fwrite($binaryStream, str_repeat('a', 2 * 1024 * 1024));
fseek($binaryStream, 0);
simdjson_base64_encode_from_stream($binaryStream);
var_dump(ftell($binaryStream));
?>
--EXPECT--
int(2097154)
int(2097152)
