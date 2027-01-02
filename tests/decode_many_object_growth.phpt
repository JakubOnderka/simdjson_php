--TEST--
simdjson_decode_many fills objects whose property table has to grow
--DESCRIPTION--
On-demand object decoding links entries into the hash table manually and calls zend_hash_extend()
for room instead of zend_hash_update(), because the size of an object is unknown while its fields
are iterated. Tables created empty start at 8 buckets, so an object with 9 or more distinct fields
exercises the growth path, and each branch of the insertion code has to behave the same as the
generic update it replaced: numeric keys become indexes in arrays but stay string keys in objects,
one-byte keys use interned strings, a duplicate field keeps the last value and adds nothing, and a
key longer than the deduplication limit is not cached. The pre-sized simdjson_decode() path uses
the same manual insertion code, so the document goes through it as well. Results are compared
against json_decode() for both object and associative decoding.
--FILE--
<?php
$long = str_repeat('L', 70); // longer than the key deduplication limit
$json = '{"a":1,"b":"two","c":[3],"d":null,"e":true,"f":0.5,"g":{"h":"i"},"j":"j1","k":"k1","a":"a2",'
      . '"123":"num","x":"xs","' . $long . '":"lg","":0,"y":"y1","y":"y2"}';

function render(mixed $v): string {
    return var_export($v, true);
}

foreach ([false, true] as $associative) {
    $expected = json_decode($json, $associative);
    $decoded = null;
    $count = 0;
    foreach (simdjson_decode_many($json, $associative) as $doc) {
        $decoded = $doc;
        $count++;
    }
    $ok = ($decoded == $expected); // loose equality: same keys and values, ignoring key order
    $sameRender = render($decoded) === render($expected);
    printf("%s: docs=%d equal_to_json_decode=%s export_matches=%s\n",
        $associative ? 'associative' : 'object', $count,
        $ok ? 'yes' : 'no', $sameRender ? 'yes' : 'no');
    if (!$ok) {
        echo "decoded:   ", render($decoded), "\n";
        echo "expected:  ", render($expected), "\n";
    }

    // the pre-sized path of simdjson_decode inserts the same interned keys manually too
    $decoded = simdjson_decode($json, $associative);
    printf("static %s: equal_to_json_decode=%s export_matches=%s\n",
        $associative ? 'associative' : 'object',
        $decoded == $expected ? 'yes' : 'no', render($decoded) === render($expected) ? 'yes' : 'no');
}

// field order in objects must match the document, growth included
$json2 = '{"f1":1,"f2":2,"f3":3,"f4":4,"f5":5,"f6":6,"f7":7,"f8":8,"f9":9,"f10":10,"f11":11}';
foreach (simdjson_decode_many($json2) as $doc) {
    echo implode(',', array_keys((array) $doc)), "\n";
}
var_dump(count((array) $doc));

// an all-numeric prefix grows the associative table through the core index path; a later
// string key must still link correctly if that growth ever packed the table
$json3 = '{"1":"a","2":"b","3":"c","4":"d","5":"e","6":"f","7":"g","8":"h","9":"i","x":0,"10":"j"}';
foreach ([false, true] as $assoc) {
    $expected = json_decode($json3, $assoc);
    foreach (simdjson_decode_many($json3, $assoc) as $doc) {
        printf("mixed-numeric assoc=%d: %s\n", $assoc, $doc == $expected ? 'ok' : 'MISMATCH');
    }
}

// numeric keys that fit the initial buckets stay in the mixed table; a one-byte string key
// arriving between them must still be found and replaced on a duplicate
$json4 = '{"1":"a","2":"b","x":"c","x":"d","1":"e"}';
foreach ([false, true] as $assoc) {
    $expected = json_decode($json4, $assoc);
    foreach (simdjson_decode_many($json4, $assoc) as $doc) {
        printf("in-grid-numeric assoc=%d: %s\n", $assoc, $doc == $expected ? 'ok' : 'MISMATCH');
    }
}
?>
--EXPECT--
object: docs=1 equal_to_json_decode=yes export_matches=yes
static object: equal_to_json_decode=yes export_matches=yes
associative: docs=1 equal_to_json_decode=yes export_matches=yes
static associative: equal_to_json_decode=yes export_matches=yes
f1,f2,f3,f4,f5,f6,f7,f8,f9,f10,f11
int(11)
mixed-numeric assoc=0: ok
mixed-numeric assoc=1: ok
in-grid-numeric assoc=0: ok
in-grid-numeric assoc=1: ok
