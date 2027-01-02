--TEST--
simdjson_utf8_len() reports characters, not bytes, before and after validation
--FILE--
<?php

function show(string $label, string $s): void {
    $first  = simdjson_utf8_len($s);              // string without IS_STR_VALID_UTF8 flag
    $second = simdjson_utf8_len($s);              // now flagged (set by the first call)
    printf("%-16s bytes=%-3d first=%-5s second=%-5s stable=%s\n",
        $label, strlen($s), var_export($first, true), var_export($second, true),
        $first === $second ? 'yes' : 'no');
}

show('empty', '');
show('ascii', 'hello');
show('latin1-2byte', "h\xC3\xA9llo");
show('cjk-3byte', "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E");
show('emoji-4byte', "a\xF0\x9F\x92\xA8b");
show('mixed', "caf\xC3\xA9 \xE2\x98\x83 \xF0\x9F\x92\xA8");
show('boundary-31', str_repeat("\xC3\xA9", 15) . 'x');
show('boundary-32', str_repeat("\xC3\xA9", 16));
show('long-cjk', str_repeat("\xE6\xBC\xA2", 1000));
show('invalid-start', "\xFFabc");
show('invalid-mid', "abc\xFFdef");
show('truncated-tail', "ab\xE6\xB0");
show('surrogate', "\xED\xA0\x80");
show('overlong', "\xC0\x80");

// Pre-flagging with simdjson_is_valid_utf8() must not change the answer
$s = "caf\xC3\xA9";
var_dump(simdjson_is_valid_utf8($s));
var_dump(simdjson_utf8_len($s));

// A decoded string may arrive pre-flagged; its answer must match a fresh copy
$obj = simdjson_decode('{"k":"\u65e5\u672c\u8a9e"}', true);
$fresh = "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E";
$fromDecode = simdjson_utf8_len($obj['k']);
$freshCopy  = simdjson_utf8_len($fresh);
var_dump($fromDecode, $freshCopy, $fromDecode === $freshCopy);
?>
--EXPECT--
empty            bytes=0   first=0     second=0     stable=yes
ascii            bytes=5   first=5     second=5     stable=yes
latin1-2byte     bytes=6   first=5     second=5     stable=yes
cjk-3byte        bytes=9   first=3     second=3     stable=yes
emoji-4byte      bytes=6   first=3     second=3     stable=yes
mixed            bytes=14  first=8     second=8     stable=yes
boundary-31      bytes=31  first=16    second=16    stable=yes
boundary-32      bytes=32  first=16    second=16    stable=yes
long-cjk         bytes=3000 first=1000  second=1000  stable=yes
invalid-start    bytes=4   first=false second=false stable=yes
invalid-mid      bytes=7   first=false second=false stable=yes
truncated-tail   bytes=4   first=false second=false stable=yes
surrogate        bytes=3   first=false second=false stable=yes
overlong         bytes=2   first=false second=false stable=yes
bool(true)
int(4)
int(3)
int(3)
bool(true)
