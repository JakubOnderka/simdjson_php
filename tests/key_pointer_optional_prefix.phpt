--TEST--
Key pointers with and without the leading '/' resolve identically
--DESCRIPTION--
simdjson_key_value(), simdjson_key_exists() and simdjson_key_count() take a JSON pointer with the
RFC 6901 leading '/' and, for backwards compatibility, also one without it. Only the second has to
be copied to prepend the slash, and the copy must reach the parser byte for byte as the caller's own
pointer would. Long pointers, which pass the short string buffer so the copy is a real allocation,
and the '~0' and '~1' escapes both go through that copy, so both are checked here for all three
functions.
--FILE--
<?php
$json = '{"code":123,"Image":{"Thumbnail":{"Url":"http://example.invalid/i/481989943"},"IDs":[1,2,3]},'
      . '"a/b":"slash key","c~d":"tilde key","~z":"tilde first","arr":[10,20,30]}';

function probe(callable $fn)
{
    try {
        $v = $fn();
    } catch (Throwable $e) {
        return get_class($e) . ': ' . $e->getMessage();
    }
    if (is_scalar($v) || $v === null) {
        return var_export($v, true);
    }
    return preg_replace('/\s+/', ' ', var_export($v, true));
}

// None of these start with '/', so the slash has to be prepended; the '/'-prefixed twin of each is
// what a caller writes today and is handed to the parser untouched.
$pointers = [
    'code',
    'Image/Thumbnail/Url',
    'a~1b',
    'c~0d',
    '~0z',
    'arr/1',
    'Image/IDs/2',
    'missing/deeply/nested/key',
    'Image/Missing',
];

$allSame = true;
foreach ($pointers as $bare) {
    $std = '/' . $bare;
    $checks = [
        'value ' => [
            function () use ($json, $bare) { return simdjson_key_value($json, $bare); },
            function () use ($json, $std) { return simdjson_key_value($json, $std); },
        ],
        'exists ' => [
            function () use ($json, $bare) { return simdjson_key_exists($json, $bare); },
            function () use ($json, $std) { return simdjson_key_exists($json, $std); },
        ],
        'count ' => [
            function () use ($json, $bare) { return simdjson_key_count($json, $bare); },
            function () use ($json, $std) { return simdjson_key_count($json, $std); },
        ],
    ];
    foreach ($checks as $label => $pair) {
        $a = probe($pair[0]);
        $b = probe($pair[1]);
        $same = $a === $b;
        $allSame = $allSame && $same;
        printf("%-7s %-28s %s\n", $label, '"' . $bare . '"', ($same ? 'same: ' : 'DIFFERS: ') . $a . ($same ? '' : ' | ' . $b));
    }
}
echo "all pointer spellings agree: ", var_export($allSame, true), "\n";
?>
--EXPECT--
value   "code"                       same: 123
exists  "code"                       same: true
count   "code"                       same: 0
value   "Image/Thumbnail/Url"        same: 'http://example.invalid/i/481989943'
exists  "Image/Thumbnail/Url"        same: true
count   "Image/Thumbnail/Url"        same: 0
value   "a~1b"                       same: 'slash key'
exists  "a~1b"                       same: true
count   "a~1b"                       same: 0
value   "c~0d"                       same: 'tilde key'
exists  "c~0d"                       same: true
count   "c~0d"                       same: 0
value   "~0z"                        same: 'tilde first'
exists  "~0z"                        same: true
count   "~0z"                        same: 0
value   "arr/1"                      same: 20
exists  "arr/1"                      same: true
count   "arr/1"                      same: 0
value   "Image/IDs/2"                same: 3
exists  "Image/IDs/2"                same: true
count   "Image/IDs/2"                same: 0
value   "missing/deeply/nested/key"  same: SimdJsonDecoderException: The JSON field referenced does not exist in this object.
exists  "missing/deeply/nested/key"  same: false
count   "missing/deeply/nested/key"  same: SimdJsonDecoderException: The JSON field referenced does not exist in this object.
value   "Image/Missing"              same: SimdJsonDecoderException: The JSON field referenced does not exist in this object.
exists  "Image/Missing"              same: false
count   "Image/Missing"              same: SimdJsonDecoderException: The JSON field referenced does not exist in this object.
all pointer spellings agree: true