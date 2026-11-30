# Changelog

## loader (unreleased)
- Linux build (`build.sh`, gcc + php-config - no phpize needed). Ported the
  three platform-specific pieces (monotonic clock, wall clock, machine
  fingerprint from `/etc/machine-id`) behind `#ifdef PHP_WIN32`; everything
  else was already portable. Manually verified end-to-end on WSL2 Ubuntu
  24.04 (PHP 8.3.6, php-dev + build-essential): built, encrypted a fixture,
  wrapped the content key for that machine's real fingerprint, and ran it -
  valid license succeeds, tampered file / no license / wrong machine all
  refuse cleanly. `loader/test/run.php` is Windows-only (drives `build.bat`).
- `loader/test/run-linux.php`: the Linux counterpart to `run.php` - drives
  `build.sh` and `/etc/machine-id` instead of `build.bat` and the registry,
  same 17 checks. Run with `php loader/test/run-linux.php`. Verified passing
  on the same WSL2 Ubuntu 24.04 environment above.
- Fixed a real crash: an invalid-length trusted public key (the unfilled
  `@@TRUSTED_KEYS@@` placeholder decodes to one) made
  `sodium_crypto_sign_verify_detached()` throw an uncaught `SodiumException`
  instead of returning false, which surfaced as an engine fatal on every
  build that has not yet had a real key injected - not just a future
  corruption. Found by hand while testing the Linux build; also applies to
  Windows (same code path) and is now fixed there too. Length-checked before
  calling it; `loader/test/run.php` still passes 17/17 afterward.
- License check now runs once per request (was once per worker process -
  wrong under PHP-FPM/Swoole), with a monotonic TTL as a second safety net.
- Optional license expiry (`expires_at`, signed, part of the license payload).
- Defensive refusal to start if the embedded release key is all zero bytes.
- Envelope encryption: one release-wide content key encrypts every app
  file; `wrap_key.php` (replaces `reencrypt.php`) only wraps that key per
  machine, in a small 64-byte file - app files are never re-encrypted per
  customer, so an update ships the same files to everyone.
- `build.bat` now `cd`s into its own directory first (it was leaking
  `.obj`/`.lib`/`.exp` into the caller's working directory).
- `loader/test/run.php`: automated end-to-end regression test covering the
  real build -> encrypt -> wrap -> run cycle and every refusal path.

## 0.1.0
- Removes comments and doc blocks.
- Renames variables local to a function; keeps parameters and everything reached by name.
- Optional byte-escaped string literals.
- Self-tests comparing output before and after.
