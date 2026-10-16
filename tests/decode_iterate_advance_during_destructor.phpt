--TEST--
simdjson_decode_iterate stays coherent when a document destructor re-enters next()
--DESCRIPTION--
Releasing the previous document runs a userland __destruct handler whenever the decoded object owns
one (here attached through the "holder" property). If that handler re-enters next() while the previous
document is being released, the extension must publish the new document before freeing the old one:
the observer sees the iterator already advanced to {"b":2} rather than the document being destroyed
({"a":1} with its holder still attached), and no document is leaked. Regression test for the advance
ordering in simdjson_decode_iterator_do_advance().
--FILE--
<?php
// Releasing the previous document can run a userland __destruct handler (the decoded object may own
// one, here via the "holder" property). That handler re-enters next(). The extension must keep the
// iterator coherent and must not leak: observing the iterator during the release must show the value
// that is being replaced as already advanced, not a document that is mid-destruction.
class Holder
{
    public $iterator;

    public function __destruct()
    {
        $observed = $this->iterator->current();
        echo "during-dtor current=" . json_encode($observed) . "\n";
        $this->iterator->next();
    }
}

$iterator = simdjson_decode_iterate('{"a":1}{"b":2}{"c":3}');
$iterator->rewind();

$value = $iterator->current();
$holder = new Holder();
$holder->iterator = $iterator;
$value->holder = $holder;
unset($value, $holder);

$iterator->next();

echo "after next: valid=" . var_export($iterator->valid(), true) . "\n";
while ($iterator->valid()) {
    echo $iterator->key() . ' ' . json_encode($iterator->current()) . "\n";
    $iterator->next();
}
echo "end\n";
?>
--EXPECT--
during-dtor current={"b":2}
after next: valid=true
2 {"c":3}
end
