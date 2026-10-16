--TEST--
simdjson_decode_iterate rejects malformed null/unknown tokens like simdjson_decode does
--DESCRIPTION--
ondemand's type() only inspects the first byte, so "nul"/"nope" were reported as null and unknown
tokens like "xyz"/"tru"/"fals" as json_type::unknown without being validated; the iterator silently
decoded them instead of rejecting. simdjson_decode throws for all of them, so the iterator must too.
Genuine null literals (null, [null], {"a":null}) still decode successfully.

--FILE--
<?php
$inputs = ['[nope]', '{"a":nul}', 'nul', 'nope', '[nul]', '[xyz]', '{"k":zzz}', 'xyz', '[tru]', '[fals]', 'null', '[null]', '{"a":null}', '[[null]]'];

$mismatch = 0;
foreach ($inputs as $json) {
    $iterate = 'OK';
    try {
        $values = [];
        foreach (simdjson_decode_iterate($json, true) as $value) {
            $values[] = $value;
        }
    } catch (Throwable $e) {
        $iterate = 'throw';
    }

    $decode = 'OK';
    try {
        simdjson_decode($json, true);
    } catch (Throwable $e) {
        $decode = 'throw';
    }

    if ($iterate !== $decode) {
        $mismatch++;
    }
    echo str_pad($json, 12), " iterate=", str_pad($iterate, 5), " decode=", str_pad($decode, 5), ' ', $iterate === $decode ? 'agree' : 'MISMATCH', "\n";
}
echo "mismatches: $mismatch\n";
?>
--EXPECT--
[nope]       iterate=throw decode=throw agree
{"a":nul}    iterate=throw decode=throw agree
nul          iterate=throw decode=throw agree
nope         iterate=throw decode=throw agree
[nul]        iterate=throw decode=throw agree
[xyz]        iterate=throw decode=throw agree
{"k":zzz}    iterate=throw decode=throw agree
xyz          iterate=throw decode=throw agree
[tru]        iterate=throw decode=throw agree
[fals]       iterate=throw decode=throw agree
null         iterate=OK    decode=OK    agree
[null]       iterate=OK    decode=OK    agree
{"a":null}   iterate=OK    decode=OK    agree
[[null]]     iterate=OK    decode=OK    agree
mismatches: 0
