# Changelog

## loader (unreleased)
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
