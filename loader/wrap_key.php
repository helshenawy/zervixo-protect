<?php

declare(strict_types=1);

/*
 * Runs once, during local:install, right after the license has been
 * activated and this machine's fingerprint is known. Wraps (encrypts) the
 * single release-wide content key - the same one encrypt.php used, the same
 * one every customer's copy of this release was encrypted with - under a
 * key derived from THIS machine, and writes the small result to a key file.
 *
 * This is envelope encryption: the many already-encrypted app files are
 * never touched here and never need to be touched again by a later update,
 * because they all still decrypt with the same content key for every
 * customer. Only this one small file is customer-specific.
 *
 * Format written: "ZXK1" | nonce(12) | tag(16) | content key, encrypted (32)
 * = 64 bytes, always. zx_loader.c's zx_unwrap_content_key() reads exactly
 * this shape from ZERVIXO_KEY_PATH (default storage/app/license/zervixo.key).
 *
 * Usage: php wrap_key.php <release-key.bin> <output-key-file> <fingerprint-hex>
 * The fingerprint is the same 64-hex-char value InstalledLicense reports;
 * local:install already resolves it and should pass it through unchanged.
 */

[, $keyFile, $outFile, $fingerprint] = $argv + [null, null, null, null];

if (! is_file((string) $keyFile) || (string) $outFile === '' || ! preg_match('/^[0-9a-f]{64}$/', (string) $fingerprint)) {
    fwrite(STDERR, "Usage: php wrap_key.php <release-key.bin> <output-key-file> <fingerprint-hex>\n");
    exit(2);
}

$contentKey = file_get_contents($keyFile);

if (strlen($contentKey) !== 32) {
    fwrite(STDERR, "release-key.bin must be exactly 32 bytes.\n");
    exit(2);
}

// Must match zx_unwrap_content_key() in the loader exactly: sha256(release_key(32) || fingerprint_bytes(32)).
$wrapKey = hash('sha256', $contentKey.hex2bin($fingerprint), true);

$nonce = random_bytes(12);
$tag = '';
$wrapped = openssl_encrypt($contentKey, 'aes-256-gcm', $wrapKey, OPENSSL_RAW_DATA, $nonce, $tag);
$wrapKey = str_repeat("\0", strlen($wrapKey));

if ($wrapped === false) {
    fwrite(STDERR, "Could not wrap the content key.\n");
    exit(1);
}

if (! is_dir(dirname($outFile))) {
    mkdir(dirname($outFile), 0700, true);
}
file_put_contents($outFile, 'ZXK1'.$nonce.$tag.$wrapped);

// The shared content key has done its job for this install; this machine
// only needs the wrapped file above from now on, never the key every other
// customer's copy was also encrypted with.
$contentKey = str_repeat("\0", strlen($contentKey));
file_put_contents($keyFile, random_bytes(32));
unlink($keyFile);

echo "content key wrapped for this machine: {$outFile}\n";
exit(0);
