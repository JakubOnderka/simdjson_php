--TEST--
mmap request body supports repeated decoding and rereading php://input
--SKIPIF--
<?php
if (!getenv('TEST_PHP_CGI_EXECUTABLE') || !getenv('TEST_PHP_EXTRA_ARGS') || !function_exists('proc_open')) {
    die('skip CGI and proc_open are required');
}
?>
--FILE--
<?php
// PHPT request sections are literal, so generate the large body and drive CGI ourselves.
$child = tempnam(sys_get_temp_dir(), 'simdjson_mmap_');
$childCode = <<<'PHP'
<?php
$original = file_get_contents('php://input');
echo 'initial=', strlen($original) > 2 * 1024 * 1024 ? 'large' : 'small', "\n";

if (getenv('SIMDJSON_TEST_MALFORMED')) {
    try {
        simdjson_decode_from_input();
        echo "error=unexpected success\n";
    } catch (RuntimeException $e) {
        echo 'error=', get_class($e), "\n";
    }
} else {
    $expected = substr($original, 1, -1);
    for ($i = 0; $i < 2; $i++) {
        $result = simdjson_decode_from_input();
        echo 'decode', $i, '=', $result === $expected ? 'ok' : 'bad', "\n";
    }
}

$reread = file_get_contents('php://input');
echo 'reread=', $reread === $original ? 'ok' : 'bad', "\n";
$exitStatus = getenv('SIMDJSON_TEST_EXIT_STATUS');
if ($exitStatus !== false && (int) $exitStatus !== 0) {
    exit((int) $exitStatus);
}
PHP;
file_put_contents($child, $childCode);

function run_mmap_request(string $child, string $body, bool $malformed, int $exitStatus = 0): string {
    $command = escapeshellarg(getenv('TEST_PHP_CGI_EXECUTABLE')) . ' -C '
        . getenv('TEST_PHP_EXTRA_ARGS')
        . ' -d enable_post_data_reading=Off -f ' . escapeshellarg($child);
    $descriptors = [
        0 => ['pipe', 'r'],
        1 => ['pipe', 'w'],
        2 => ['pipe', 'w'],
    ];
    $env = array_merge(getenv(), [
        'REDIRECT_STATUS' => '1',
        'REQUEST_METHOD' => 'POST',
        'CONTENT_TYPE' => 'application/json',
        'CONTENT_LENGTH' => (string) strlen($body),
        'SCRIPT_FILENAME' => $child,
        'PATH_TRANSLATED' => $child,
        'SIMDJSON_TEST_MALFORMED' => $malformed ? '1' : '0',
        'SIMDJSON_TEST_EXIT_STATUS' => (string) $exitStatus,
    ]);
    $process = proc_open($command, $descriptors, $pipes, null, $env);
    if (!is_resource($process)) {
        return "proc_open failed\n";
    }

    fwrite($pipes[0], $body);
    fclose($pipes[0]);
    $output = stream_get_contents($pipes[1]);
    $errors = stream_get_contents($pipes[2]);
    fclose($pipes[1]);
    fclose($pipes[2]);
    $status = proc_close($process);

    // CGI headers are not part of the test script's output.
    $output = preg_replace("/\A.*?\r?\n\r?\n/s", '', $output, 1);
    if ($status !== 0 || $errors !== '') {
        $output .= $errors;
        if ($status !== 0) {
            $output .= "exit_status=$status\n";
        }
    }
    return $output;
}

try {
    $size = 2 * 1024 * 1024 + 123;
    $valid = '"' . str_repeat('a', $size - 2) . '"';
    $malformed = '"' . str_repeat('a', $size - 2) . 'x';

    echo "valid\n", run_mmap_request($child, $valid, false);
    echo "malformed\n", run_mmap_request($child, $malformed, true);
    echo "exit\n", run_mmap_request($child, $valid, false, 23);
} finally {
    unlink($child);
}
?>
--EXPECT--
valid
initial=large
decode0=ok
decode1=ok
reread=ok
malformed
initial=large
error=SimdJsonDecoderException
reread=ok
exit
initial=large
decode0=ok
decode1=ok
reread=ok
exit_status=23
