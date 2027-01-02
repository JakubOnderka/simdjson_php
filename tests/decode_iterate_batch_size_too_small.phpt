--TEST--
simdjson_decode_iterate grows a batch that is too small for a document instead of failing
--DESCRIPTION--
A single document larger than $batch_size used to raise CAPACITY ("This parser can't support a
document that big") and require the caller to pass a larger $batch_size. simdjson_decode_iterate now
grows the batch on demand and resumes at the overflowing document, so a too-small batch is handled
transparently - both for the default batch and for an explicitly-requested one.
--FILE--
<?php
$big = json_encode(['data' => str_repeat('x', 2_000_000)]);

// The default batch_size (1,000,000) is smaller than this single document; the batch now grows
// automatically, so iteration succeeds without the caller specifying a larger $batch_size.
foreach (simdjson_decode_iterate($big) as $value) {
    var_dump(strlen($value->data));
}

// A document larger than an explicitly-requested batch is also handled by growing to fit.
$stream = '{"id":1}' . "\n" . json_encode(['id' => 2, 'blob' => str_repeat('y', 100000)]) . "\n" . '{"id":3}';
foreach (simdjson_decode_iterate($stream, true, 512, 1024) as $value) {
    echo 'id=' . $value['id'] . ' blob=' . strlen($value['blob'] ?? '') . "\n";
}
?>
--EXPECT--
int(2000000)
id=1 blob=0
id=2 blob=100000
id=3 blob=0
