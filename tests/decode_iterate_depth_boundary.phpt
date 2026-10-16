--TEST--
simdjson_decode_iterate enforces the depth limit at exactly the same boundary as simdjson_decode
--DESCRIPTION--
simdjson_decode delegates the depth limit to simdjson's stage 2, which only opens a level when it
descends into a NON-EMPTY container (empty containers add no level). The on-demand iterator path
must reject and accept exactly the same documents. This matrix compares both functions across the
boundary, with emphasis on the empty-container cases a naive guard gets wrong.

--FILE--
<?php
$cases = [
    ['5', 1], ['"s"', 1], ['true', 1], ['null', 1],
    ['[]', 1], ['{}', 1], ['[1]', 1], ['[1]', 2],
    ['[[]]', 2], ['[{}]', 2], ['[[1]]', 2], ['[[1]]', 3],
    ['[[[]]]', 2], ['[[[]]]', 3], ['[[[[1]]]]', 2], ['[[[[1]]]]', 3],
    ['{"a":1}', 1], ['{"a":1}', 2], ['{"a":{}}', 2], ['{"a":[[]]}', 3],
    ['[[],[],1]', 2], ['{"x":{"y":{"z":[]}}}', 4], ['[{"a":[[]]}]', 4],
];

$mismatch = 0;
foreach ($cases as [$json, $depth]) {
    $iterate = 'OK';
    try {
        foreach (simdjson_decode_iterate($json, false, $depth) as $value) {
        }
    } catch (Throwable $e) {
        $iterate = 'ERR';
    }

    $decode = 'OK';
    try {
        simdjson_decode($json, false, $depth);
    } catch (Throwable $e) {
        $decode = 'ERR';
    }

    if ($iterate !== $decode) {
        $mismatch++;
    }
    printf("%-18s depth=%d iterate=%s decode=%s %s\n", $json, $depth, $iterate, $decode, $iterate === $decode ? 'agree' : 'MISMATCH');
}
echo "mismatches: $mismatch\n";
?>
--EXPECT--
5                  depth=1 iterate=OK decode=OK agree
"s"                depth=1 iterate=OK decode=OK agree
true               depth=1 iterate=OK decode=OK agree
null               depth=1 iterate=OK decode=OK agree
[]                 depth=1 iterate=OK decode=OK agree
{}                 depth=1 iterate=OK decode=OK agree
[1]                depth=1 iterate=ERR decode=ERR agree
[1]                depth=2 iterate=OK decode=OK agree
[[]]               depth=2 iterate=OK decode=OK agree
[{}]               depth=2 iterate=OK decode=OK agree
[[1]]              depth=2 iterate=ERR decode=ERR agree
[[1]]              depth=3 iterate=OK decode=OK agree
[[[]]]             depth=2 iterate=ERR decode=ERR agree
[[[]]]             depth=3 iterate=OK decode=OK agree
[[[[1]]]]          depth=2 iterate=ERR decode=ERR agree
[[[[1]]]]          depth=3 iterate=ERR decode=ERR agree
{"a":1}            depth=1 iterate=ERR decode=ERR agree
{"a":1}            depth=2 iterate=OK decode=OK agree
{"a":{}}           depth=2 iterate=OK decode=OK agree
{"a":[[]]}         depth=3 iterate=OK decode=OK agree
[[],[],1]          depth=2 iterate=OK decode=OK agree
{"x":{"y":{"z":[]}}} depth=4 iterate=OK decode=OK agree
[{"a":[[]]}]       depth=4 iterate=OK decode=OK agree
mismatches: 0
