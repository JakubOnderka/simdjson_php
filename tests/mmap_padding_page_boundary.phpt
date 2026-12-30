--TEST--
mmap decoding is safely padded around page boundaries
--SKIPIF--
<?php
if (!function_exists('shell_exec')) {
    echo "skip shell_exec() is not available\n";
    exit;
}
if ((int) @shell_exec('getconf PAGESIZE') <= 0) {
    echo "skip getconf PAGESIZE is not available\n";
}
?>
--FILE--
<?php
/*
 * The parser may read up to simdjson::SIMDJSON_PADDING (64) bytes past the end
 * of the mapped input. The kernel zero-fills the remainder of the last page of
 * a file mapping, so files whose size is not a page multiple and whose last
 * page has at least 64 bytes after the last byte are mapped directly; for
 * page-multiple sizes and sizes whose padding window would cross the end of
 * the mapping, a reserved zero-filled padding mapping is used instead. Both
 * paths must decode identically - a mismatch or a crash means the direct
 * mapping was chosen where the padding is not readable.
 */
$pageSize = (int) shell_exec('getconf PAGESIZE'); // positive, guaranteed by --SKIPIF--

// 1 MiB is the smallest mmap-eligible size and a page multiple on every
// platform PHP supports with mmap (4 KiB / 16 KiB / 64 KiB pages).
$base = 1024 * 1024;
$tails = [0, 1, 2, 63, 64, 65, intdiv($pageSize, 2),
    $pageSize - 65, $pageSize - 64, $pageSize - 63, $pageSize - 1];

$dir = sys_get_temp_dir();
$case = 0;
foreach ($tails as $tail) {
    // Spread a couple of cases over more pages, keeping each size distinct.
    $size = $base + $case * $pageSize + $tail;
    $json = '["' . str_repeat('a', $size - 4) . '"]';
    if (strlen($json) !== $size) {
        throw new RuntimeException("cannot build size $size");
    }
    $path = $dir . '/simdjson_mmap_pad_' . $case . '.json';
    file_put_contents($path, $json);

    $stream = fopen($path, 'rb');
    $result = simdjson_decode_from_stream($stream);
    $reference = json_decode($json, true);
    var_dump($result === $reference, ftell($stream) === $size);
    fclose($stream);
    unlink($path);
    $case++;
}

// Decoding from a non-zero position: the document still ends at EOF, so the
// same padding logic applies. Leading spaces keep every suffix a valid JSON
// document; start in the middle of the space padding.
$size = $base + $pageSize + 64;
$pad = intdiv($pageSize, 3);
$json = str_repeat(' ', $pad) . '["' . str_repeat('a', $size - $pad - 4) . '"]';
if (strlen($json) !== $size) {
    throw new RuntimeException("cannot build padded size $size");
}
$path = $dir . '/simdjson_mmap_pad_offset.json';
file_put_contents($path, $json);
$stream = fopen($path, 'rb');
fseek($stream, $pad - 17);
$result = simdjson_decode_from_stream($stream);
$reference = json_decode($json, true);
var_dump($result === $reference, ftell($stream) === $size);
fclose($stream);
unlink($path);
?>
--EXPECTF--
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
bool(true)
