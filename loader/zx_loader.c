/*
 * zx_loader - Zervixo native loader (Zend extension).
 *
 * What it does: hooks the engine's file-compile step. A file that starts
 * with the magic header "ZXP1" is decrypted in memory (never written to
 * disk as plain PHP) and compiled directly; every other file goes through
 * unchanged. Decryption only runs once a genuine, machine-matching license
 * is found - otherwise protected files refuse to run at all.
 *
 * Key handling is envelope encryption, same shape as any KMS: every ZXP1
 * file in a release is encrypted with ONE release-wide "content key" -
 * identical in every customer's copy, so a later update ships the same
 * files to everyone, no per-customer re-encryption. What differs per
 * customer is a tiny separate file (ZXK1, see zx_unwrap_content_key) that
 * holds that content key WRAPPED (itself encrypted) under a key derived
 * from that one machine's fingerprint. The loader only ever unwraps it in
 * memory, never writes the unwrapped content key to disk.
 *
 * This is OBFUSCATION-GRADE PROTECTION, not a commercial-strength encoder:
 * it stops casual copying and reading on disk; a determined reverse
 * engineer with full admin access to the machine and tools like a kernel
 * debugger can still recover the plaintext while it runs. There is no
 * anti-debugging, anti-dumping or virtualization here by design.
 *
 * Crypto: AES-256-GCM via the engine's own OpenSSL extension (openssl_decrypt),
 * so this file carries no cryptographic implementation of its own beyond a
 * textbook SHA-256 used only to derive the per-machine key. Signature check:
 * the engine's own libsodium extension (sodium_crypto_sign_verify_detached),
 * same algorithm the application itself already uses for licenses.
 */

#include "php.h"
#include "zend_extensions.h"
#include "zend_compile.h"
#include "zend_exceptions.h"
#include <ctype.h>
#ifdef PHP_WIN32
#include <windows.h>
#else
#include <time.h>
#endif

/* Missing from this PHP's Windows headers for a build outside php-src's own
 * tree; ZEND_API already resolves to __declspec(dllexport) here, which is
 * exactly what this one exported symbol needs too. */
#ifndef ZEND_EXT_API
#define ZEND_EXT_API ZEND_DLEXPORT
#endif
ZEND_EXTENSION();

#define ZX_MAGIC "ZXP1"
#define ZX_MAGIC_LEN 4
#define ZX_NONCE_LEN 12
#define ZX_TAG_LEN 16
#define ZX_KEY_LEN 32

/* The wrapped-content-key file: "ZXK1" + nonce(12) + tag(16) + the content
 * key itself encrypted (32 bytes in, 32 bytes out for AES-GCM) = 64 bytes,
 * always exactly this size. Written once, by wrap_key.php, during install. */
#define ZX_WRAP_MAGIC "ZXK1"
#define ZX_WRAP_MAGIC_LEN 4
#define ZX_WRAP_FILE_LEN (ZX_WRAP_MAGIC_LEN + ZX_NONCE_LEN + ZX_TAG_LEN + ZX_KEY_LEN)

/* ---- textbook SHA-256 (public domain shape), used only to mix the
 * embedded release key with this machine's fingerprint into one key that
 * is never written down anywhere. Not a protection mechanism by itself. */
#include "zx_sha256.h"

/* ---- the embedded release key, kept as four separately XOR'd pieces so it
 * is not one scannable 32-byte string in the binary. This slows a casual
 * strings/grep pass; it does not stop someone who disassembles this DLL.
 * Generated per build by generate_key.php; compiling without running that
 * first (zx_key.h missing) is a build error on purpose, not a 0x00 key. */
#include "zx_key.h"

/* Trusted Ed25519 public keys (base64), same list as
 * app/Core/Licensing/TrustedLicenseKeys.php. Empty here is deliberate: a
 * placeholder test key is injected by the build script for local testing
 * only and must never be the list used for a real customer build. */
static const char *zx_trusted_keys[] = {
	"@@TRUSTED_KEYS@@",
	NULL
};

/* Re-checked at the start of every request via zx_activate() below - this
 * TTL is only a second layer, for a single very long-lived request (a CLI
 * queue worker that never returns, for example) where no new request ever
 * arrives to trigger that reset. Measured with zx_monotonic_ms() rather
 * than wall-clock time: it is immune to the clock being turned back, which
 * anyone with admin rights on the machine can otherwise do trivially. */
#define ZX_LICENSE_RECHECK_MS (60 * 1000)

static zend_op_array *(*zx_original_compile_file)(zend_file_handle *file_handle, int type);
static int zx_license_checked = 0;
static int zx_license_ok = 0;
static uint64_t zx_license_checked_at = 0;
static unsigned char zx_derived_key[ZX_KEY_LEN];

/* A monotonic millisecond counter, immune to the wall clock being turned
 * back - see ZX_LICENSE_RECHECK_MS above for why that matters here. */
static uint64_t zx_monotonic_ms(void)
{
#ifdef PHP_WIN32
	return (uint64_t) GetTickCount64();
#else
	struct timespec ts;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (uint64_t) ts.tv_sec * 1000ULL + (uint64_t) (ts.tv_nsec / 1000000L);
#endif
}

static void zx_release_key(unsigned char out[32])
{
	int i;
	for (i = 0; i < 8; i++) {
		out[i]      = zx_key_part0[i] ^ zx_key_mask[i];
		out[8 + i]  = zx_key_part1[i] ^ zx_key_mask[8 + i];
		out[16 + i] = zx_key_part2[i] ^ zx_key_mask[16 + i];
		out[24 + i] = zx_key_part3[i] ^ zx_key_mask[24 + i];
	}
}

/* Current wall-clock Unix time, for license "expires_at" only - this one
 * needs real calendar time, not the monotonic GetTickCount64() the recheck
 * interval uses. Computed from GetSystemTimeAsFileTime() instead of the
 * CRT's time(): PHP's own win32/time.h sits ahead of the real one on this
 * build's include path and guards itself with the same macro the real
 * header would, so its "#include <time.h>" is a no-op the second time and
 * time()'s prototype never actually arrives - avoiding it here avoids an
 * implicit-declaration warning for a path that still happened to work. */
static zend_long zx_wall_clock_now(void)
{
#ifdef PHP_WIN32
	FILETIME ft;
	ULARGE_INTEGER uli;
	GetSystemTimeAsFileTime(&ft);
	uli.LowPart = ft.dwLowDateTime;
	uli.HighPart = ft.dwHighDateTime;
	/* 100ns ticks since 1601-01-01 -> seconds since 1970-01-01. */
	return (zend_long) ((uli.QuadPart - 116444736000000000ULL) / 10000000ULL);
#else
	return (zend_long) time(NULL);
#endif
}

/* Reads HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid, the same source
 * App\Core\Licensing\MachineFingerprint uses, then sha256("zervixo|" + guid)
 * as 32 raw bytes - matching that class's own hex digest byte for byte. */
static int zx_machine_fingerprint(unsigned char out[32])
{
#ifdef PHP_WIN32
	HKEY key;
	char guid[128];
	DWORD size = sizeof(guid);
	DWORD type = 0;
	char input[160];
	int len;

	if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", 0,
			KEY_READ | KEY_WOW64_64KEY, &key) != ERROR_SUCCESS) {
		return 0;
	}

	if (RegQueryValueExA(key, "MachineGuid", NULL, &type, (BYTE *) guid, &size) != ERROR_SUCCESS
			|| type != REG_SZ) {
		RegCloseKey(key);
		return 0;
	}
	RegCloseKey(key);

	while (size > 0 && (guid[size - 1] == '\0' || guid[size - 1] == '\r' || guid[size - 1] == '\n')) {
		size--;
	}

	/* MachineFingerprint lower-cases the GUID before hashing; match that. */
	{
		DWORD j;
		for (j = 0; j < size; j++) {
			guid[j] = (char) tolower((unsigned char) guid[j]);
		}
	}

	len = snprintf(input, sizeof(input), "zervixo|%.*s", (int) size, guid);
	if (len <= 0 || (size_t) len >= sizeof(input)) {
		return 0;
	}

	zx_sha256((const unsigned char *) input, (size_t) len, out);
	return 1;
#else
	/* Same source as App\Core\Licensing\MachineFingerprint's Linux branch:
	 * is_readable('/etc/machine-id') ? trim(file_get_contents(...)) : ''.
	 * No case change here - unlike the Windows registry value, this file's
	 * own convention is already lower-case hex, and PHP's branch for this
	 * path does not call strtolower(). */
	FILE *fp;
	char id[128];
	size_t read_bytes;
	size_t start, end;
	char input[160];
	int len;

	fp = fopen("/etc/machine-id", "rb");
	if (!fp) {
		return 0;
	}
	read_bytes = fread(id, 1, sizeof(id) - 1, fp);
	fclose(fp);
	id[read_bytes] = '\0';

	start = 0;
	while (start < read_bytes && isspace((unsigned char) id[start])) {
		start++;
	}
	end = read_bytes;
	while (end > start && isspace((unsigned char) id[end - 1])) {
		end--;
	}
	if (end <= start) {
		return 0;
	}

	len = snprintf(input, sizeof(input), "zervixo|%.*s", (int) (end - start), id + start);
	if (len <= 0 || (size_t) len >= sizeof(input)) {
		return 0;
	}

	zx_sha256((const unsigned char *) input, (size_t) len, out);
	return 1;
#endif
}

static int zx_base64_decode_into(const char *b64, size_t b64_len, zend_string **out)
{
	zval func, retval, args[1];

	ZVAL_UNDEF(&retval);
	ZVAL_STRING(&func, "base64_decode");
	ZVAL_STRINGL(&args[0], b64, b64_len);

	if (call_user_function(NULL, NULL, &func, &retval, 1, args) != SUCCESS
			|| Z_TYPE(retval) != IS_STRING) {
		zval_ptr_dtor(&args[0]);
		zval_ptr_dtor(&func);
		return 0;
	}

	*out = zend_string_copy(Z_STR(retval));
	zval_ptr_dtor(&retval);
	zval_ptr_dtor(&args[0]);
	zval_ptr_dtor(&func);
	return 1;
}

static zend_string *zx_decrypt(const unsigned char *nonce, const unsigned char *tag,
		const char *ciphertext, size_t ciphertext_len, const unsigned char *key);

static int zx_json_decode_into(zend_string *json, zval *out)
{
	zval func, args[2];

	ZVAL_STRING(&func, "json_decode");
	ZVAL_STR(&args[0], zend_string_copy(json));
	ZVAL_TRUE(&args[1]);

	if (call_user_function(NULL, NULL, &func, out, 2, args) != SUCCESS) {
		zval_ptr_dtor(&args[0]);
		zval_ptr_dtor(&func);
		return 0;
	}

	zval_ptr_dtor(&args[0]);
	zval_ptr_dtor(&func);
	return Z_TYPE_P(out) == IS_ARRAY;
}

/* zx_decrypt() needs a key before it can be used, so this cannot reuse it
 * directly - it computes the WRAPPING key (sha256(release_key||fingerprint),
 * same derivation wrap_key.php used at install time) into a local buffer,
 * uses that only to decrypt the small ZXK1 file, and only writes the result
 * (the actual content key, the same one in every customer's copy) into
 * zx_derived_key. A copy of the app files on a machine with a different
 * fingerprint has nothing that unwraps correctly for it, independently of
 * whether the license file itself is also present and otherwise valid. */
static int zx_unwrap_content_key(const unsigned char fingerprint[32])
{
	const char *path;
	FILE *fp;
	unsigned char blob[ZX_WRAP_FILE_LEN];
	unsigned char wrap_key[ZX_KEY_LEN];
	zend_string *content_key;
	int ok;

	path = getenv("ZERVIXO_KEY_PATH");
	if (!path || !*path) {
		path = "storage/app/license/zervixo.key";
	}

	fp = fopen(path, "rb");
	if (!fp) {
		return 0;
	}
	if (fread(blob, 1, sizeof(blob), fp) != sizeof(blob)) {
		fclose(fp);
		return 0;
	}
	fclose(fp);

	if (memcmp(blob, ZX_WRAP_MAGIC, ZX_WRAP_MAGIC_LEN) != 0) {
		return 0;
	}

	zx_release_key(wrap_key);
	zx_sha256_keyed(fingerprint, wrap_key);

	content_key = zx_decrypt(blob + ZX_WRAP_MAGIC_LEN, blob + ZX_WRAP_MAGIC_LEN + ZX_NONCE_LEN,
			(const char *) (blob + ZX_WRAP_MAGIC_LEN + ZX_NONCE_LEN + ZX_TAG_LEN), ZX_KEY_LEN, wrap_key);
	memset(wrap_key, 0, sizeof(wrap_key));

	ok = (content_key != NULL && ZSTR_LEN(content_key) == ZX_KEY_LEN);
	if (ok) {
		memcpy(zx_derived_key, ZSTR_VAL(content_key), ZX_KEY_LEN);
	}
	if (content_key) {
		memset(ZSTR_VAL(content_key), 0, ZSTR_LEN(content_key));
		zend_string_release(content_key);
	}
	return ok;
}

/* True only for a license file whose signature verifies against one of our
 * trusted keys AND whose fingerprint matches this machine. The same two
 * checks App\Core\Licensing\InstalledLicense performs in PHP; done here too
 * so a protected file never decrypts on the wrong machine or an altered
 * license, independently of the application layer. */
static int zx_license_is_valid(void)
{
	const char *path;
	FILE *fp;
	long size;
	zend_string *contents;
	zval envelope, *payload_z, *signature_z;
	zend_string *payload = NULL, *signature = NULL;
	int ok = 0;
	int i;

	ZVAL_UNDEF(&envelope);
	path = getenv("ZERVIXO_LICENSE_PATH");
	if (!path || !*path) {
		path = "storage/app/license/zervixo.lic";
	}

	fp = fopen(path, "rb");
	if (!fp) {
		return 0;
	}
	fseek(fp, 0, SEEK_END);
	size = ftell(fp);
	fseek(fp, 0, SEEK_SET);
	if (size <= 0 || size > 1048576) {
		fclose(fp);
		return 0;
	}
	contents = zend_string_alloc((size_t) size, 0);
	if (fread(ZSTR_VAL(contents), 1, (size_t) size, fp) != (size_t) size) {
		fclose(fp);
		zend_string_release(contents);
		return 0;
	}
	fclose(fp);
	ZSTR_VAL(contents)[size] = '\0';

	if (!zx_json_decode_into(contents, &envelope)) {
		zend_string_release(contents);
		return 0;
	}
	zend_string_release(contents);

	payload_z = zend_hash_str_find(Z_ARRVAL(envelope), "payload", sizeof("payload") - 1);
	signature_z = zend_hash_str_find(Z_ARRVAL(envelope), "signature", sizeof("signature") - 1);

	if (!payload_z || Z_TYPE_P(payload_z) != IS_STRING
			|| !signature_z || Z_TYPE_P(signature_z) != IS_STRING
			|| !zx_base64_decode_into(Z_STRVAL_P(payload_z), Z_STRLEN_P(payload_z), &payload)
			|| !zx_base64_decode_into(Z_STRVAL_P(signature_z), Z_STRLEN_P(signature_z), &signature)) {
		zval_ptr_dtor(&envelope);
		if (payload) zend_string_release(payload);
		return 0;
	}
	zval_ptr_dtor(&envelope);

	for (i = 0; zx_trusted_keys[i]; i++) {
		zend_string *key_raw = NULL;
		zval func, retval, args[3];
		int verified;

		ZVAL_UNDEF(&retval);
		if (!zx_base64_decode_into(zx_trusted_keys[i], strlen(zx_trusted_keys[i]), &key_raw)) {
			continue;
		}

		/* sodium_crypto_sign_verify_detached() throws a SodiumException
		 * (not a return value) for a wrong-length key - fatal otherwise,
		 * since an uncaught exception from an internal function called
		 * this way surfaces as a crash, not a clean "false". The unfilled
		 * build placeholder decodes to some short, wrong-length garbage,
		 * so this path is exercised on every build that has not yet had a
		 * real key injected, not only a future corruption. */
		if (ZSTR_LEN(key_raw) != 32) {
			zend_string_release(key_raw);
			continue;
		}

		ZVAL_STRING(&func, "sodium_crypto_sign_verify_detached");
		ZVAL_STR_COPY(&args[0], signature);
		ZVAL_STR_COPY(&args[1], payload);
		ZVAL_STR(&args[2], key_raw);

		verified = (call_user_function(NULL, NULL, &func, &retval, 3, args) == SUCCESS
				&& Z_TYPE(retval) == IS_TRUE);

		zval_ptr_dtor(&args[0]);
		zval_ptr_dtor(&args[1]);
		zval_ptr_dtor(&args[2]);
		zval_ptr_dtor(&func);
		if (Z_TYPE(retval) != IS_UNDEF) {
			zval_ptr_dtor(&retval);
		}

		if (verified) {
			ok = 1;
			break;
		}
	}

	if (ok) {
		zval decoded;
		unsigned char fingerprint[32];
		zval *fp_z, *exp_z;

		ok = 0;
		if (zx_json_decode_into(payload, &decoded)) {
			fp_z = zend_hash_str_find(Z_ARRVAL(decoded), "fingerprint", sizeof("fingerprint") - 1);
			exp_z = zend_hash_str_find(Z_ARRVAL(decoded), "expires_at", sizeof("expires_at") - 1);

			/* "expires_at" (unix timestamp, seconds) is optional: a license
			 * with none of this field never expires. One signed by us can
			 * always carry it, so a time-limited (subscription/trial) license
			 * is just a different payload, not a different code path - the
			 * signature still covers it, so a customer cannot edit it in. */
			if (exp_z && (Z_TYPE_P(exp_z) == IS_LONG || Z_TYPE_P(exp_z) == IS_DOUBLE)) {
				zend_long expires_at = (Z_TYPE_P(exp_z) == IS_LONG) ? Z_LVAL_P(exp_z) : (zend_long) Z_DVAL_P(exp_z);

				if (zx_wall_clock_now() >= expires_at) {
					zval_ptr_dtor(&decoded);
					zend_string_release(payload);
					zend_string_release(signature);
					return 0;
				}
			}

			if (fp_z && Z_TYPE_P(fp_z) == IS_STRING && Z_STRLEN_P(fp_z) == 64
					&& zx_machine_fingerprint(fingerprint)) {
				char hex[65];
				int j;
				for (j = 0; j < 32; j++) {
					snprintf(hex + j * 2, 3, "%02x", fingerprint[j]);
				}
				ok = (strcmp(hex, Z_STRVAL_P(fp_z)) == 0) && zx_unwrap_content_key(fingerprint);
			}
			zval_ptr_dtor(&decoded);
		}
	}

	zend_string_release(payload);
	zend_string_release(signature);
	return ok;
}

static zend_string *zx_decrypt(const unsigned char *nonce, const unsigned char *tag,
		const char *ciphertext, size_t ciphertext_len, const unsigned char *key)
{
	zval func, retval, args[6];
	zend_string *result = NULL;

	ZVAL_UNDEF(&retval);
	ZVAL_STRING(&func, "openssl_decrypt");
	ZVAL_STRINGL(&args[0], ciphertext, ciphertext_len);
	ZVAL_STRING(&args[1], "aes-256-gcm");
	ZVAL_STRINGL(&args[2], (const char *) key, ZX_KEY_LEN);
	ZVAL_LONG(&args[3], 1 /* OPENSSL_RAW_DATA */);
	ZVAL_STRINGL(&args[4], (const char *) nonce, ZX_NONCE_LEN);
	ZVAL_STRINGL(&args[5], (const char *) tag, ZX_TAG_LEN);

	if (call_user_function(NULL, NULL, &func, &retval, 6, args) == SUCCESS
			&& Z_TYPE(retval) == IS_STRING) {
		result = zend_string_copy(Z_STR(retval));
	}

	for (int i = 0; i < 6; i++) {
		zval_ptr_dtor(&args[i]);
	}
	zval_ptr_dtor(&func);
	if (Z_TYPE(retval) != IS_UNDEF) {
		zval_ptr_dtor(&retval);
	}
	return result;
}

static zend_op_array *zx_compile_file(zend_file_handle *file_handle, int type)
{
	FILE *fp;
	char header[ZX_MAGIC_LEN];
	char *filename;

	if (!file_handle->filename) {
		return zx_original_compile_file(file_handle, type);
	}
	filename = ZSTR_VAL(file_handle->filename);

	fp = fopen(filename, "rb");
	if (!fp) {
		return zx_original_compile_file(file_handle, type);
	}

	if (fread(header, 1, ZX_MAGIC_LEN, fp) != ZX_MAGIC_LEN
			|| memcmp(header, ZX_MAGIC, ZX_MAGIC_LEN) != 0) {
		fclose(fp);
		return zx_original_compile_file(file_handle, type);
	}

	if (!zx_license_checked || (zx_monotonic_ms() - zx_license_checked_at) >= ZX_LICENSE_RECHECK_MS) {
		zx_license_checked = 1;
		zx_license_checked_at = zx_monotonic_ms();
		/* Ordinary production hygiene, the same advice every PHP deployment
		 * guide gives for a live server: a step debugger has no place here,
		 * since it can show a breakpoint's local variables - including the
		 * plaintext this loader only ever meant to hold briefly. Not a
		 * detection of debugging in general, only of this one extension
		 * being loaded, checked once, in the open, with a plain message. */
		if (zend_hash_str_exists(&module_registry, "xdebug", sizeof("xdebug") - 1)) {
			fclose(fp);
			zend_error_noreturn(E_ERROR, "Zervixo: a step debugger (Xdebug) is loaded; protected files refuse to run while one is active.");
			return NULL;
		}
		zx_license_ok = zx_license_is_valid();
	}

	if (!zx_license_ok) {
		fclose(fp);
		zend_error_noreturn(E_ERROR, "Zervixo: no valid license for this installation; protected files cannot run.");
		return NULL;
	}

	{
		unsigned char nonce[ZX_NONCE_LEN];
		unsigned char tag[ZX_TAG_LEN];
		long remaining;
		char *ciphertext;
		size_t read_bytes;
		zend_string *plaintext;
		zend_op_array *op_array;

		if (fread(nonce, 1, ZX_NONCE_LEN, fp) != ZX_NONCE_LEN
				|| fread(tag, 1, ZX_TAG_LEN, fp) != ZX_TAG_LEN) {
			fclose(fp);
			zend_error_noreturn(E_ERROR, "Zervixo: %s is not a valid protected file.", filename);
			return NULL;
		}

		remaining = 0;
		{
			long pos = ftell(fp);
			fseek(fp, 0, SEEK_END);
			remaining = ftell(fp) - pos;
			fseek(fp, pos, SEEK_SET);
		}

		ciphertext = (char *) malloc((size_t) remaining > 0 ? (size_t) remaining : 1);
		read_bytes = remaining > 0 ? fread(ciphertext, 1, (size_t) remaining, fp) : 0;
		fclose(fp);

		if (read_bytes != (size_t) remaining) {
			free(ciphertext);
			zend_error_noreturn(E_ERROR, "Zervixo: %s could not be read.", filename);
			return NULL;
		}

		plaintext = zx_decrypt(nonce, tag, ciphertext, read_bytes, zx_derived_key);
		memset(ciphertext, 0, (size_t) remaining);
		free(ciphertext);

		if (!plaintext) {
			zend_error_noreturn(E_ERROR, "Zervixo: %s is corrupted, altered, or was built for a different machine.", filename);
			return NULL;
		}

		op_array = zend_compile_string(plaintext, filename, ZEND_COMPILE_POSITION_AT_OPEN_TAG);
		/* The decrypted PHP source is cleared as soon as the engine is done
		 * reading it, instead of lingering as an ordinary PHP string. */
		memset(ZSTR_VAL(plaintext), 0, ZSTR_LEN(plaintext));
		zend_string_release(plaintext);

		return op_array;
	}
}

static int zx_startup(zend_extension *extension)
{
	int i;
	int all_zero = 1;

	(void) extension;
	zx_release_key(zx_derived_key); /* overwritten once a valid license is seen */

	/* zx_key.h is required to exist (build.bat checks that), but nothing
	 * stops it holding an all-zero key - from a build script bug, or a
	 * placeholder nobody filled in. An all-zero key is not a real secret,
	 * so refuse to start rather than silently decrypt every release with
	 * one everybody effectively already knows. */
	for (i = 0; i < ZX_KEY_LEN; i++) {
		if (zx_derived_key[i] != 0) {
			all_zero = 0;
			break;
		}
	}
	if (all_zero) {
		zend_error_noreturn(E_ERROR, "Zervixo: the embedded release key is all zero bytes; this build is misconfigured.");
		return FAILURE;
	}

	zx_original_compile_file = zend_compile_file;
	zend_compile_file = zx_compile_file;
	return SUCCESS;
}

static void zx_shutdown(zend_extension *extension)
{
	(void) extension;
	/* Nothing sensitive to wipe here: zx_derived_key is reset from the
	 * embedded release key at the start of every request by zx_activate()
	 * regardless of what it held before, so there is no residual secret
	 * this process is the last holder of. */
	memset(zx_derived_key, 0, sizeof(zx_derived_key));
}

/* Under php-cli this runs once anyway, so nothing changes there. Under a
 * persistent runtime (PHP-FPM, Swoole, RoadRunner) the worker PROCESS lives
 * across many requests, but zx_license_checked/zx_license_ok are process-wide
 * statics - without this, the very first request a worker ever serves would
 * decide its license status for that worker's entire remaining lifetime:
 * a license installed, renewed, or revoked after that first check would be
 * invisible to it until the worker restarts. Resetting the flag here makes
 * every request re-check, which is what "no valid license -> refuse" and
 * "license now valid -> allow" both need to actually hold per-request. */
static void zx_activate(void)
{
	zx_license_checked = 0;
	/* zx_derived_key may already hold a PREVIOUS request's unwrapped content
	 * key. It is only ever used after zx_license_ok is set, and that always
	 * happens through a fresh zx_unwrap_content_key() call this request (or
	 * not at all) - so this reset is defence in depth, not load-bearing: no
	 * request can read a stale content key left over from an earlier one. */
	zx_release_key(zx_derived_key);
}

ZEND_DLEXPORT zend_extension zend_extension_entry = {
	"Zervixo Loader",
	"0.1.0",
	"Zervixo",
	"https://zervixo.com",
	"Copyright (c) Zervixo",
	zx_startup,
	zx_shutdown,
	zx_activate,
	NULL, /* deactivate */
	NULL, /* message handler */
	NULL, /* op_array handler */
	NULL, /* statement handler */
	NULL, /* fcall begin handler */
	NULL, /* fcall end handler */
	NULL, /* op_array ctor */
	NULL, /* op_array dtor */
	STANDARD_ZEND_EXTENSION_PROPERTIES
};
