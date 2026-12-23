<?php
[, $host, $port, $ca, $user] = $argv;
$ctx = stream_context_create(['ssl' => ['cafile' => $ca, 'peer_name' => $host]]);
$s = stream_socket_client("tls://$host:$port", $errno, $error, 10, STREAM_CLIENT_CONNECT, $ctx);
if (!$s) exit("không kết nối được: $error\n");

function reply($s) {
    $h = fgets($s);
    if ($h === false) exit("mất kết nối\n");
    $h = rtrim($h, "\r\n");
    if (str_starts_with($h, '$')) {
        $n = (int) substr($h, 1);
        return $n < 0 ? '(nil)' : substr(stream_get_contents($s, $n + 2), 0, $n);
    }
    if (str_starts_with($h, '*')) {
        $all = [];
        for ($i = (int) substr($h, 1); $i > 0; $i--) $all[] = reply($s);
        return implode("\n", $all);
    }
    return $h;
}

function send($s, array $args) {
    $out = '*' . count($args) . "\r\n";
    foreach ($args as $a) $out .= '$' . strlen($a) . "\r\n$a\r\n";
    fwrite($s, $out);
    return reply($s);
}

$r = send($s, ['AUTH', $user, getenv('SENTINEL_LOGIN_PASSWORD')]);
if ($r !== '+OK') exit("$r\n");
while (($line = fgets(STDIN)) !== false) {
    $args = preg_split('/\s+/', trim($line), -1, PREG_SPLIT_NO_EMPTY);
    if ($args) echo send($s, $args), "\n";
}
