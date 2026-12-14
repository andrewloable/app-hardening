<?php
// Safe look-alikes: verify.sh must not flag any line in this file.
curl_setopt($ch, CURLOPT_SSL_VERIFYHOST, 2);
$stmt = $pdo->prepare('SELECT * FROM users WHERE name = ?');
