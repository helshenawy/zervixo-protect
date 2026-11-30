<?php

declare(strict_types=1);

/*
 * Encrypts PHP files into the format zx_loader.c reads:
 *   "ZXP1" | nonce(12) | tag(16) | AES-256-GCM ciphertext
 * using the release key from release-key.bin (written by generate_key.php
 * - must be the SAME key that was baked into the loader DLL this release
 * ships, or the loader will refuse every file as corrupted).
 *
 * Usage: php encrypt.php <release-key.bin> <folder> [--only=app,Modules]
 * Protects .php files in place (skips *.blade.php, vendor/, node_modules/).
 * This is the strong half of protection; combine with protect.php's
 * obfuscation only for files this tool is not given (it has no reason to
 * obfuscate what it already encrypts).
 */

$keyFile = $argv[1] ?? '';
$folder = isset($argv[2]) ? rtrim($argv[2], '/\\') : '';
$only = [''];

foreach (array_slice($argv, 3) as $arg) {
    if (str_starts_with($arg, '--only=')) {
        $only = array_filter(explode(',', substr($arg, 7)));
    }
}

if (! is_file($keyFile) || ! is_dir($folder)) {
    fwrite(STDERR, "Usage: php encrypt.php <release-key.bin> <folder> [--only=a,b]\n");
    exit(2);
}

$key = file_get_contents($keyFile);

if (strlen($key) !== 32) {
    fwrite(STDERR, "release-key.bin must be exactly 32 bytes.\n");
    exit(2);
}

$encrypted = 0;
$failed = [];
$files = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($folder, FilesystemIterator::SKIP_DOTS));

foreach ($files as $file) {
    $path = $file->getPathname();
    $relative = str_replace('\\', '/', substr($path, strlen($folder) + 1));

    if (! str_ends_with($relative, '.php') || str_ends_with($relative, '.blade.php')
            || preg_match('~(^|/)(vendor|node_modules|\.git|storage)/~', $relative)) {
        continue;
    }

    if ($only !== [''] && array_filter($only, fn (string $f): bool => str_starts_with($relative, $f.'/')) === []) {
        continue;
    }

    $source = (string) file_get_contents($path);
    $nonce = random_bytes(12);
    $tag = '';
    $ciphertext = openssl_encrypt($source, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $nonce, $tag);

    if ($ciphertext === false) {
        $failed[] = $relative;

        continue;
    }

    file_put_contents($path, "ZXP1".$nonce.$tag.$ciphertext);
    $encrypted++;
}

echo "encrypted: {$encrypted}, failed: ".count($failed)."\n";
foreach (array_slice($failed, 0, 10) as $name) {
    fwrite(STDERR, "  {$name}\n");
}
exit($failed === [] && $encrypted > 0 ? 0 : 1);
