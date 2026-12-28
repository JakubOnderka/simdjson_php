--TEST--
simdjson_decode_from_stream() handles a stream positioned past EOF
--FILE--
<?php
$stream = tmpfile();
fwrite($stream, 'true');
fseek($stream, 9000);

try {
    simdjson_decode_from_stream($stream);
} catch (SimdJsonDecoderException $e) {
    echo $e->getMessage(), "\n";
}
?>
--EXPECT--
no JSON found
