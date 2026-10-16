--TEST--
simdjson_decode_iterate reports its current document to the garbage collector (get_gc)
--DESCRIPTION--
SimdJsonDecodeIterator has no userland properties, so it must report the document it currently holds
(intern->current) through a get_gc handler. When a decoded object references the iterator back, they
form a reference cycle that gc_collect_cycles() can only reclaim if get_gc exposes intern->current:
the Collector destructor must run during gc_collect_cycles(), not at request shutdown.

--FILE--
<?php
class Collector
{
    public function __destruct()
    {
        echo "cycle collected\n";
    }
}

function scoped(): void
{
    // Two documents so the iterator stays mid-stream after the break: intern->current still
    // references the decoded object. Pointing that object back at the iterator forms a reference
    // cycle that only gc_collect_cycles() can reclaim if the object reports intern->current from
    // its get_gc handler.
    $iterator = simdjson_decode_iterate('{"a":1}{"b":2}', false);
    foreach ($iterator as $value) {
        $value->cycle = $iterator;
        $value->ref = new Collector();
        break;
    }
    unset($iterator, $value);

    gc_collect_cycles();
    echo "after gc\n";
}

scoped();
echo "end\n";
?>
--EXPECT--
cycle collected
after gc
end
