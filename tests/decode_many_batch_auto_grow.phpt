--TEST--
simdjson_decode_many auto-grows batch_size without masking real errors
--DESCRIPTION--
When a document exceeds $batch_size the batch grows and iteration resumes at the overflowing
document. This must (1) yield every document exactly once and in order across a grow, (2) still
surface malformed input that follows an oversized document (grow must not swallow CAPACITY-vs-malformed
distinction), and (3) keep enforcing the depth limit on an oversized document after growing.
--FILE--
<?php
$huge = '{"id":9,"blob":"' . str_repeat('x', 60000) . '"}';
$small = '{"id":1}{"id":2}';

// Oversized document in the middle of a stream: every document is yielded, in order, once the
// batch grows to fit it.
echo "== yields every document across a grow ==\n";
foreach (simdjson_decode_many($small . "\n" . $huge . "\n" . '{"id":3}', true, 512, 4096) as $v) {
    echo 'id=' . $v['id'] . ' blob=' . strlen($v['blob'] ?? '') . "\n";
}

// Growing must not mask malformed input: a broken document after the oversized one still throws.
echo "== malformed after oversized still throws ==\n";
try {
    foreach (simdjson_decode_many($small . "\n" . $huge . "\n" . '{"broken', true, 512, 4096) as $v) {
        echo 'id=' . $v['id'] . "\n";
    }
} catch (\RuntimeException $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}

// The depth limit is still enforced on an oversized document after the batch has grown. The batch
// must actually overflow ($deep plus the leading documents exceed it), or growth never runs and
// the case would pass even if growing reset the requested depth.
echo "== depth still enforced after grow ==\n";
$deep = '{"id":5,"d":' . str_repeat('[', 30) . '1' . str_repeat(']', 30) . '}';
try {
    foreach (simdjson_decode_many($small . "\n" . $deep, true, 10, 32) as $v) {
        echo 'id=' . $v['id'] . "\n";
    }
} catch (\RuntimeException $e) {
    echo get_class($e), ': ', $e->getMessage(), "\n";
}
?>
--EXPECT--
== yields every document across a grow ==
id=1 blob=0
id=2 blob=0
id=9 blob=60000
id=3 blob=0
== malformed after oversized still throws ==
id=1
id=2
id=9
SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
== depth still enforced after grow ==
id=1
id=2
SimdJsonDecoderException: The JSON document was too deep (too many nested objects and arrays)
