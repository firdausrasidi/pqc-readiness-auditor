<?php

openssl_public_encrypt($payload, $encrypted, $publicKey);

$value = Crypt::encrypt($secret);

$curve = 'ECDSA';
$digest = hash('sha-384', $payload);

$kem = 'ML-KEM-768';
