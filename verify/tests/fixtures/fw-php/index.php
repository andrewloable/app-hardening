<?php
// Deliberately insecure fixture for verify/tests/run.sh. Nothing here is real.
ini_set('display_errors', '1');
curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
$rows = $pdo->query("SELECT * FROM users WHERE name = '$name'");
