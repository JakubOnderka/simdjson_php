--TEST--
simdjson_decode_many keeps document offsets correct when a BOM is present and the batch grows
--DESCRIPTION--
iterate_many() skips a leading UTF-8 BOM, which shifts every offset the parser reports by three
bytes relative to the input it was handed. Growing the batch converts such an offset back into an
offset into the full input, so forgetting the BOM resumes inside a document that was already
yielded and repeats it. Every check compares a batch that has to grow against the same input
decoded in a single batch: the documents must be identical, which is what catches any drift.
--FILE--
<?php
$bom = "\xEF\xBB\xBF";
$big = '{"blob":"' . str_repeat('x', 6000) . '"}';

function collect(iterable $it): array
{
    $out = [];
    foreach ($it as $k => $v) {
        $out[] = $k . ':' . (is_array($v) ? 'blob=' . strlen($v['blob']) : var_export($v, true));
    }
    return $out;
}

function describe(callable $fn): string
{
    try {
        return implode(' ', collect($fn()));
    } catch (\RuntimeException $e) {
        return get_class($e) . ': ' . $e->getMessage();
    }
}

// The oversized $big does not fit the 128-byte batch, so the batch grows to reach it.
$json = $bom . "1\n22\n" . $big . "\n99\n";
echo "== every document once, in order ==\n";
echo describe(fn() => simdjson_decode_many($json, true, 512, 128)), "\n";

// Growing must not change the result: same documents as decoding the input in one batch.
echo "== batch that grows matches a single batch ==\n";
var_dump(collect(simdjson_decode_many($json, true, 512, 128)) === collect(simdjson_decode_many($json, true, 512, 0)));

// Same input without the BOM has to produce the same documents apart from the leading scalar
// offset, i.e. the BOM must not add or drop a document.
$noBom = substr($json, 3);
var_dump(count(collect(simdjson_decode_many($json, true, 512, 128))) === count(collect(simdjson_decode_many($noBom, true, 512, 128))));

// A stream whose only document is oversized, behind a BOM: resumed exactly at that document.
echo "== oversized document right after the BOM ==\n";
echo describe(fn() => simdjson_decode_many($bom . $big . "\n", true, 512, 128)), "\n";

// A BOM in the middle of the stream is not whitespace between documents, so it is rejected; a grow
// must not turn that rejection into a silently accepted document.
echo "== stray BOM between documents ==\n";
echo describe(fn() => simdjson_decode_many($bom . "7\n" . $bom . $big . "\n", true, 512, 128)), "\n";
echo describe(fn() => simdjson_decode_many($bom . "7\n" . $bom . $big . "\n", true, 512, 0)), "\n";
?>
--EXPECT--
== every document once, in order ==
0:1 1:22 2:blob=6000 3:99
== batch that grows matches a single batch ==
bool(true)
bool(true)
== oversized document right after the BOM ==
0:blob=6000
== stray BOM between documents ==
SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
SimdJsonDecoderException: The JSON document has an improper structure: missing or superfluous commas, braces, missing keys, etc.
