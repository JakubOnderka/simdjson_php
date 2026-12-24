--TEST--
simdjson_encode() releases the hooked property value when the get hook throws after returning
--SKIPIF--
<?php
if (PHP_VERSION_ID < 80400) echo "skip property hooks are supported since PHP 8.4\n";
?>
--FILE--
<?php

class Value
{
    public function __destruct()
    {
        echo "Value::__destruct\n";
    }
}

class ThrowOnFree
{
    public function __destruct()
    {
        throw new Exception('thrown while freeing the get hook frame');
    }
}

class Container
{
    public $hooked {
        get {
            $local = new ThrowOnFree();
            return new Value();
        }
    }
}

/* The get hook publishes its return value, then the exception surfaces while the
 * hook frame is freed. simdjson_encode_object() must drop that value on its
 * EG(exception) bail-out, otherwise it stays alive until request shutdown. */
try {
    simdjson_encode(new Container());
} catch (Throwable $e) {
    echo $e::class, ': ', $e->getMessage(), "\n";
}

echo "--\n";

/* A get hook that throws without returning leaves the temporary undefined; the
 * value release above must not turn into a double release on this path. */
class PlainThrow
{
    public $hooked {
        get {
            throw new RuntimeException('plain throw');
        }
    }
}

try {
    simdjson_encode(new PlainThrow());
} catch (Throwable $e) {
    echo $e::class, ': ', $e->getMessage(), "\n";
}

echo "done\n";
?>
--EXPECT--
Value::__destruct
Exception: thrown while freeing the get hook frame
--
RuntimeException: plain throw
done
