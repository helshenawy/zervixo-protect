<?php

declare(strict_types=1);

/*
 * Automated regression test for the loader (zx_loader.c): builds it with a
 * throw-away test key, runs the real encrypt -> wrap_key -> run cycle
 * (envelope encryption: one release-wide content key, wrapped per machine),
 * and checks every refusal path (no license, wrong machine, expired,
 * corrupted file, missing/corrupted key file) plus the re-wrap promise that
 * an update never has to touch already-encrypted app files again.
 *
 * Runs entirely in a temp copy - the committed zx_loader.c, zx_key.h
 * placeholder, and loader/test/hello.plain.php fixture are never touched.
 *
 * Requires the same local toolchain build.bat needs (VS Build Tools +
 * the PHP devel pack - see build.bat for paths) and a PHP CLI with the
 * sodium and openssl extensions already loaded for running THIS script
 * (Herd's default php.exe has both).
 *
 * Usage: php loader/test/run.php
 */

$loaderDir = dirname(__DIR__);
$repoRoot = dirname($loaderDir);

foreach (['sodium', 'openssl'] as $ext) {
    if (! extension_loaded($ext)) {
        fwrite(STDERR, "This script itself needs the {$ext} extension loaded (to issue test licenses).\n");
        exit(2);
    }
}

$tmp = sys_get_temp_dir().'/zx-loader-test-'.bin2hex(random_bytes(4));
mkdir($tmp);
mkdir($tmp.'/app');

$failed = 0;
$check = function (bool $ok, string $label) use (&$failed): void {
    echo ($ok ? 'ok  ' : 'FAIL ').$label."\n";
    if (! $ok) {
        $failed++;
    }
};

// ---- 1. Build the loader with a throw-away test key -----------------------

copy($loaderDir.'/zx_loader.c', $tmp.'/zx_loader.c');
copy($loaderDir.'/zx_sha256.h', $tmp.'/zx_sha256.h');
copy($loaderDir.'/build.bat', $tmp.'/build.bat');

$keypair = sodium_crypto_sign_keypair();
$secretKey = sodium_crypto_sign_secretkey($keypair);
$publicKeyB64 = base64_encode(sodium_crypto_sign_publickey($keypair));

$source = file_get_contents($tmp.'/zx_loader.c');
$source = str_replace('"@@TRUSTED_KEYS@@"', '"'.$publicKeyB64.'"', $source, $count);
if ($count !== 1) {
    fwrite(STDERR, "Could not find the @@TRUSTED_KEYS@@ placeholder in zx_loader.c.\n");
    exit(1);
}
file_put_contents($tmp.'/zx_loader.c', $source);

shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($loaderDir.'/generate_key.php').' '.escapeshellarg($tmp));
$check(is_file($tmp.'/zx_key.h') && is_file($tmp.'/release-key.bin'), 'release key generated');

$buildOutput = shell_exec('cmd /c "'.escapeshellarg($tmp.'/build.bat').' 2>&1"');
$check(is_file($tmp.'/zx_loader.dll'), 'loader built');
if (! is_file($tmp.'/zx_loader.dll')) {
    echo $buildOutput."\n";
    exit(1);
}

// ---- 2. Encrypt + install-time reencrypt a test fixture --------------------

copy(__DIR__.'/hello.plain.php', $tmp.'/app/hello.php');
copy(__DIR__.'/hello.plain.php', $tmp.'/hello.plain.php');

shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($loaderDir.'/encrypt.php').' '
    .escapeshellarg($tmp.'/release-key.bin').' '.escapeshellarg($tmp.'/app'));
$check(str_starts_with((string) file_get_contents($tmp.'/app/hello.php'), 'ZXP1'), 'fixture encrypted');

$guidOutput = shell_exec('reg query "HKLM\SOFTWARE\Microsoft\Cryptography" /v MachineGuid');
preg_match('/MachineGuid\s+REG_SZ\s+(\S+)/', (string) $guidOutput, $m);
$fingerprint = hash('sha256', 'zervixo|'.strtolower($m[1] ?? ''));
$check(strlen($fingerprint) === 64 && ($m[1] ?? '') !== '', 'machine fingerprint read');

$keyFile = $tmp.'/zervixo.key';
// release-key.bin is consumed and wiped by wrap_key.php, so take a copy
// first - this harness still needs it afterward to issue a SECOND wrap
// for the "wrong machine" / multi-install scenarios below.
copy($tmp.'/release-key.bin', $tmp.'/release-key.bin.bak');
shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($loaderDir.'/wrap_key.php').' '
    .escapeshellarg($tmp.'/release-key.bin').' '.escapeshellarg($keyFile).' '.escapeshellarg($fingerprint));
$check(! is_file($tmp.'/release-key.bin'), 'content key wrapped for this machine, release key wiped');
$check(is_file($keyFile) && filesize($keyFile) === 64, 'wrapped key file is the expected 64 bytes');

// ---- 3. Run the protected fixture under each scenario ----------------------

$extDir = dirname(PHP_BINARY).'/ext';
$run = function (?string $licensePath, ?string $keyPath = null, ?string $script = null) use ($tmp, $extDir, $keyFile): array {
    $keyPath ??= $keyFile;
    $env = ($licensePath !== null ? 'set "ZERVIXO_LICENSE_PATH='.$licensePath.'" && ' : 'set "ZERVIXO_LICENSE_PATH=" && ')
        .($keyPath !== '' ? 'set "ZERVIXO_KEY_PATH='.$keyPath.'" && ' : 'set "ZERVIXO_KEY_PATH=" && ');
    // -n plus explicit extension_dir/extension flags: Herd's php.bat/php.exe
    // wrapper otherwise silently swallows -d zend_extension=... on its own.
    $cmd = $env.escapeshellarg(PHP_BINARY)
        .' -n -d extension_dir='.escapeshellarg($extDir)
        .' -d extension=php_sodium.dll -d extension=php_openssl.dll'
        .' -d zend_extension='.escapeshellarg($tmp.'/zx_loader.dll')
        .' '.escapeshellarg($script ?? $tmp.'/app/hello.php').' 2>&1';
    $output = shell_exec('cmd /c "'.$cmd.'"');

    return [(string) $output];
};

$issueLicense = function (string $path, string $fp, ?int $expiresAt) use ($secretKey): void {
    $claims = ['fingerprint' => $fp];
    if ($expiresAt !== null) {
        $claims['expires_at'] = $expiresAt;
    }
    $payload = json_encode($claims);
    $signature = sodium_crypto_sign_detached($payload, $secretKey);
    file_put_contents($path, json_encode([
        'payload' => base64_encode($payload),
        'signature' => base64_encode($signature),
    ]));
};

$baseline = shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($tmp.'/hello.plain.php').' 2>&1');

$validLic = $tmp.'/valid.lic';
$issueLicense($validLic, $fingerprint, null);
[$out] = $run($validLic);
$check($out === $baseline, 'valid license: output matches plaintext baseline');

[$out] = $run($validLic);
$check($out === $baseline, 'valid license: reproducible across a second run');

$futureLic = $tmp.'/future.lic';
$issueLicense($futureLic, $fingerprint, time() + 3600);
[$out] = $run($futureLic);
$check($out === $baseline, 'not-yet-expired license: runs');

$expiredLic = $tmp.'/expired.lic';
$issueLicense($expiredLic, $fingerprint, time() - 3600);
[$out] = $run($expiredLic);
$check(str_contains($out, 'no valid license'), 'expired license: refused');

$wrongLic = $tmp.'/wrong.lic';
$issueLicense($wrongLic, str_repeat('0', 64), null);
[$out] = $run($wrongLic);
$check(str_contains($out, 'no valid license'), 'wrong-machine license: refused');

[$out] = $run(null);
$check(str_contains($out, 'no valid license'), 'no license file: refused');

[$out] = $run($validLic, $tmp.'/does-not-exist.key');
$check(str_contains($out, 'no valid license'), 'valid license but missing key file: refused');

$corruptKeyFile = $tmp.'/corrupt.key';
$keyBytes = file_get_contents($keyFile);
$keyBytes[40] = chr(ord($keyBytes[40]) ^ 0xFF);
file_put_contents($corruptKeyFile, $keyBytes);
[$out] = $run($validLic, $corruptKeyFile);
$check(str_contains($out, 'no valid license'), 'valid license but corrupted key file: refused');

copy($tmp.'/app/hello.php', $tmp.'/app/corrupt.php');
$bytes = file_get_contents($tmp.'/app/corrupt.php');
$bytes[40] = chr(ord($bytes[40]) ^ 0xFF);
file_put_contents($tmp.'/app/corrupt.php', $bytes);
[$out] = $run($validLic, null, $tmp.'/app/corrupt.php');
$check(str_contains($out, 'corrupted'), 'corrupted ciphertext: refused');

// ---- the envelope-encryption promise: re-wrapping (a second install, or
// reissuing the key file after it's lost) never touches app/hello.php - the
// same already-encrypted file still decrypts fine with a brand new wrap. ----

$secondKeyFile = $tmp.'/second-install.key';
shell_exec(escapeshellarg(PHP_BINARY).' '.escapeshellarg($loaderDir.'/wrap_key.php').' '
    .escapeshellarg($tmp.'/release-key.bin.bak').' '.escapeshellarg($secondKeyFile).' '.escapeshellarg($fingerprint));
$check(is_file($secondKeyFile) && filesize($secondKeyFile) === 64, 'content key re-wrapped from backup release key');
[$out] = $run($validLic, $secondKeyFile);
$check($out === $baseline, 'same untouched app file decrypts fine under the fresh wrap (no per-update re-encryption)');

// ---- cleanup ----------------------------------------------------------------

$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) {
    $f->isDir() ? rmdir($f->getPathname()) : unlink($f->getPathname());
}
rmdir($tmp);

echo $failed === 0 ? "\nOK: all loader checks passed\n" : "\n{$failed} failed\n";
exit($failed === 0 ? 0 : 1);
