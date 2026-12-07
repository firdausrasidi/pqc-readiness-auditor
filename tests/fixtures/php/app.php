<?php

$key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]);
openssl_sign($document, $signature, $key, OPENSSL_ALGO_SHA256);

$cipher = 'aes-256-gcm';
$encrypted = openssl_encrypt($payload, $cipher, $appKey);

$hash = password_hash($password, PASSWORD_BCRYPT);
