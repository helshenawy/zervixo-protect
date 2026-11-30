<?php

declare(strict_types=1);

/*
 * Local testing only: puts this test signing key's public half into
 * zx_loader.c's trusted-keys placeholder, so the loader we build here can
 * verify licenses signed by the throw-away key from the earlier real-build
 * trial. A real customer build injects the production public key(s) instead
 * (the same list as TrustedLicenseKeys.php) and must never ship this one.
 */

$publicKey = $argv[1] ?? '';

if ($publicKey === '' || strlen(base64_decode($publicKey, true) ?: '') !== SODIUM_CRYPTO_SIGN_PUBLICKEYBYTES) {
    fwrite(STDERR, "Usage: php inject-test-key.php <base64 ed25519 public key>\n");
    exit(2);
}

$path = __DIR__.'/zx_loader.c';
$source = file_get_contents($path);
$replaced = str_replace('"@@TRUSTED_KEYS@@"', '"'.$publicKey.'"', $source, $count);

if ($count !== 1) {
    fwrite(STDERR, "Placeholder not found (already injected?).\n");
    exit(1);
}

file_put_contents($path, $replaced);
echo "Injected test key into zx_loader.c.\n";
