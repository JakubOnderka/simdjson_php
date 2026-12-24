--TEST--
simdjson_encode() encodes backed hooked properties that have no get hook
--SKIPIF--
<?php
if (PHP_VERSION_ID < 80400) echo "skip property hooks are supported since PHP 8.4\n";
?>
--FILE--
<?php

class BackedSetOnly
{
    public int $p = 7 { set => $value; }
}

class BackedSetOnlyUninitialized
{
    public int $u { set => $value; }
}

class UntypedSetOnly
{
    public $t { set => $value; }
}

class GetComputed
{
    public int $base = 42;
    public int $d { get => $this->base * 2; }
}

class VirtualGet
{
    public int $v { get => 42; }
}

/* Properties with hooks only are stored as IS_PTR in the properties table.
 * Reading a backed property without a get hook returns the backing slot and
 * leaves the temporary zval undefined, so the encoder must use the value
 * returned by zend_read_property_ex() and not the temporary. */
$objects = [
    new BackedSetOnly(),
    new BackedSetOnlyUninitialized(),
    new UntypedSetOnly(),
    new GetComputed(),
    new VirtualGet(),
];

foreach ($objects as $object) {
    $json = simdjson_encode($object);
    printf("%s: %s (json_encode parity: %s)\n",
        get_class($object),
        $json,
        $json === json_encode($object) ? 'yes' : 'no'
    );
}
?>
--EXPECT--
BackedSetOnly: {"p":7} (json_encode parity: yes)
BackedSetOnlyUninitialized: {"u":null} (json_encode parity: yes)
UntypedSetOnly: {"t":null} (json_encode parity: yes)
GetComputed: {"base":42,"d":84} (json_encode parity: yes)
VirtualGet: {"v":42} (json_encode parity: yes)
