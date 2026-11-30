<?php

declare(strict_types=1);

/*
 * Runs once, during local:install, after the license has been activated and
 * the machine fingerprint is known. Re-encrypts every protected file with a
 * key mixed into this one machine, then throws away the shared release key
 * it was shipped with.
 *
 * Before: every customer's copy of a release decrypts with the same
 * embedded release key (gated only by the license check at runtime).
 * After: this installation's files decrypt with sha256(release_key ||
 * fingerprint) only - the loader derives the matching key from a GENUINE,
 * matching license the same way; a copy of these files on another machine
 * is encrypted wrong for it even before the license gate is reached.
 *
 * Usage: php reencrypt.php <release-key.bin> <app-folder> <fingerprint-hex>
 * The fingerprint is the same 64-hex-char value InstalledLicense reports;
 * local:install already resolves it and should pass it through unchanged.
 */

[, $keyFile, $folder, $fingerprint] = $argv + [null, null, null, null];

if (! is_file((string) $keyFile) || ! is_dir((string) $folder) || ! preg_match('/^[0-9a-f]{64}$/', (string) $fingerprint)) {
    fwrite(STDERR, "Usage: php reencrypt.php <release-key.bin> <app-folder> <fingerprint-hex>\n");
    exit(2);
}

$releaseKey = file_get_contents($keyFile);

if (strlen($releaseKey) !== 32) {
    fwrite(STDERR, "release-key.bin must be exactly 32 bytes.\n");
    exit(2);
}

// Must match zx_sha256_keyed() in the loader exactly: sha256(release_key(32) || fingerprint_bytes(32)).
$installKey = hash('sha256', $releaseKey.hex2bin($fingerprint), true);

$done = 0;
$failed = [];
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($folder, FilesystemIterator::SKIP_DOTS));

foreach ($files as $file) {
    $path = $file->getPathname();

    if (! str_ends_with($path, '.php')) {
        continue;
    }

    $raw = (string) file_get_contents($path);

    if (! str_starts_with($raw, 'ZXP1')) {
        continue; // not a protected file
    }

    $nonce = substr($raw, 4, 12);
    $tag = substr($raw, 16, 16);
    $ciphertext = substr($raw, 32);

    $plaintext = openssl_decrypt($ciphertext, 'aes-256-gcm', $releaseKey, OPENSSL_RAW_DATA, $nonce, $tag);

    if ($plaintext === false) {
        $failed[] = $path;

        continue;
    }

    $newNonce = random_bytes(12);
    $newTag = '';
    $newCiphertext = openssl_encrypt($plaintext, 'aes-256-gcm', $installKey, OPENSSL_RAW_DATA, $newNonce, $newTag);
    // The plaintext lived in a PHP string; overwrite before it is freed.
    $plaintext = str_repeat("\0", strlen($plaintext));

    file_put_contents($path, 'ZXP1'.$newNonce.$newTag.$newCiphertext);
    $done++;
}

// The shared key has done its job; only this installation's own files
// (now keyed to its machine) stay useful on this computer from here on.
file_put_contents($keyFile, random_bytes(32));
unlink($keyFile);

echo "re-encrypted: {$done}, failed: ".count($failed)."\n";
exit($failed === [] ? 0 : 1);
