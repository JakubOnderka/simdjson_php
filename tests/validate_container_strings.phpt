--TEST--
simdjson_validate() checks strings inside containers (not just raw bytes), like simdjson_decode()
--FILE--
<?php
/*
 * simdjson_validate() must reject invalid escapes, unpaired surrogates and
 * truncated escapes inside containers. The pre-5.6 implementation checked
 * container strings as raw bytes only and wrongly accepted several of these,
 * while simdjson_decode() rejected them.
 */
$cases = [
    '["\\x"]'                  => false, // invalid escape
    '["\\"]'                   => false, // escaped quote leaves string unterminated
    '["\\u00zz"]'              => false, // invalid hex in \u escape
    '["\\u12"]'                => false, // truncated \u escape
    '["\\ud800"]'              => false, // unpaired surrogate
    '["\\ud800\\udc00"]'       => true,  // valid surrogate pair
    '["\\b\\f\\n\\r\\t\\/"]'   => true,  // valid escapes
    '[{"k":"a\\"b"}]'          => true,  // escaped quote inside object value
    '[1e999]'                  => true,  // overflow to infinity decodes as double
    '[9999999999999999999999]' => true,  // integer beyond 64 bits decodes as double
    '[tru]'                    => false, // malformed literal
];
foreach ($cases as $json => $expected) {
    $v = simdjson_validate($json);
    try {
        simdjson_decode($json, false);
        $d = true;
    } catch (RuntimeException $e) {
        $d = false;
    }
    /* The verdict token is last and never a space, so the file and the output
     * are both invariant under trailing-whitespace stripping. */
    printf("%-28s validate=%-5s decode=%-5s expected=%-5s %s\n", $json, var_export($v, true), var_export($d, true), var_export($expected, true), ($v === $d && $v === $expected) ? 'OK' : 'MISMATCH');
}
?>
--EXPECT--
["\x"]                       validate=false decode=false expected=false OK
["\"]                        validate=false decode=false expected=false OK
["\u00zz"]                   validate=false decode=false expected=false OK
["\u12"]                     validate=false decode=false expected=false OK
["\ud800"]                   validate=false decode=false expected=false OK
["\ud800\udc00"]             validate=true  decode=true  expected=true  OK
["\b\f\n\r\t\/"]             validate=true  decode=true  expected=true  OK
[{"k":"a\"b"}]               validate=true  decode=true  expected=true  OK
[1e999]                      validate=true  decode=true  expected=true  OK
[9999999999999999999999]     validate=true  decode=true  expected=true  OK
[tru]                        validate=false decode=false expected=false OK
