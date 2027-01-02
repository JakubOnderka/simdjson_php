--TEST--
simdjson_encode() releases temporary hooked property values after encoding
--SKIPIF--
<?php
if (PHP_VERSION_ID < 80400) echo "skip property hooks are supported since PHP 8.4\n";
?>
--FILE--
<?php

class HookValue
{
    public string $payload = 'data';
    public function __destruct() { echo "destroyed\n"; }
}

class Holder
{
    public HookValue $h { get => new HookValue(); }
    public int $x = 1;
}

$o = new Holder();
echo simdjson_encode($o), "\n";
echo "done\n";
?>
--EXPECT--
destroyed
{"h":{"payload":"data"},"x":1}
done
