<?php

$secret = 'DummySecretValue123';
$encrypted = openssl_encrypt($payload, 'aes-256-cbc', $secret);
