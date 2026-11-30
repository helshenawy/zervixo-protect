/*
 * Minimal, textbook SHA-256 (FIPS 180-4), used only to mix the embedded
 * release key with this machine's fingerprint into the AES key. This is an
 * ordinary, publicly documented hash function - not a protection mechanism
 * by itself, and not a reimplementation of anything proprietary.
 */
#ifndef ZX_SHA256_H
#define ZX_SHA256_H

#include <string.h>
#include <stdint.h>

typedef struct {
	uint32_t state[8];
	uint64_t bitlen;
	unsigned char buffer[64];
	size_t buffer_len;
} zx_sha256_ctx;

static const uint32_t zx_sha256_k[64] = {
	0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
	0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
	0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
	0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
	0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
	0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
	0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
	0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define ZX_ROTR(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void zx_sha256_block(zx_sha256_ctx *ctx, const unsigned char block[64])
{
	uint32_t w[64];
	uint32_t a, b, c, d, e, f, g, h;
	int i;

	for (i = 0; i < 16; i++) {
		w[i] = ((uint32_t) block[i * 4] << 24) | ((uint32_t) block[i * 4 + 1] << 16)
			| ((uint32_t) block[i * 4 + 2] << 8) | ((uint32_t) block[i * 4 + 3]);
	}
	for (i = 16; i < 64; i++) {
		uint32_t s0 = ZX_ROTR(w[i - 15], 7) ^ ZX_ROTR(w[i - 15], 18) ^ (w[i - 15] >> 3);
		uint32_t s1 = ZX_ROTR(w[i - 2], 17) ^ ZX_ROTR(w[i - 2], 19) ^ (w[i - 2] >> 10);
		w[i] = w[i - 16] + s0 + w[i - 7] + s1;
	}

	a = ctx->state[0]; b = ctx->state[1]; c = ctx->state[2]; d = ctx->state[3];
	e = ctx->state[4]; f = ctx->state[5]; g = ctx->state[6]; h = ctx->state[7];

	for (i = 0; i < 64; i++) {
		uint32_t s1 = ZX_ROTR(e, 6) ^ ZX_ROTR(e, 11) ^ ZX_ROTR(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t temp1 = h + s1 + ch + zx_sha256_k[i] + w[i];
		uint32_t s0 = ZX_ROTR(a, 2) ^ ZX_ROTR(a, 13) ^ ZX_ROTR(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t temp2 = s0 + maj;

		h = g; g = f; f = e; e = d + temp1;
		d = c; c = b; b = a; a = temp1 + temp2;
	}

	ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
	ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void zx_sha256_init(zx_sha256_ctx *ctx)
{
	static const uint32_t iv[8] = {
		0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
	};
	memcpy(ctx->state, iv, sizeof(iv));
	ctx->bitlen = 0;
	ctx->buffer_len = 0;
}

static void zx_sha256_update(zx_sha256_ctx *ctx, const unsigned char *data, size_t len)
{
	size_t i = 0;

	if (ctx->buffer_len > 0) {
		size_t need = 64 - ctx->buffer_len;
		size_t take = need < len ? need : len;
		memcpy(ctx->buffer + ctx->buffer_len, data, take);
		ctx->buffer_len += take;
		i += take;
		if (ctx->buffer_len == 64) {
			zx_sha256_block(ctx, ctx->buffer);
			ctx->bitlen += 512;
			ctx->buffer_len = 0;
		}
	}

	for (; i + 64 <= len; i += 64) {
		zx_sha256_block(ctx, data + i);
		ctx->bitlen += 512;
	}

	if (i < len) {
		memcpy(ctx->buffer, data + i, len - i);
		ctx->buffer_len = len - i;
	}
}

static void zx_sha256_final(zx_sha256_ctx *ctx, unsigned char out[32])
{
	unsigned char pad[72];
	size_t pad_len;
	uint64_t total_bits = ctx->bitlen + (uint64_t) ctx->buffer_len * 8;
	int i;

	pad_len = (ctx->buffer_len < 56) ? (56 - ctx->buffer_len) : (120 - ctx->buffer_len);
	memset(pad, 0, sizeof(pad));
	pad[0] = 0x80;
	zx_sha256_update(ctx, pad, pad_len);

	for (i = 0; i < 8; i++) {
		pad[i] = (unsigned char) (total_bits >> (56 - i * 8));
	}
	/* bypass the normal buffering path for the final, exact-size block */
	ctx->bitlen -= (uint64_t) ctx->buffer_len * 8;
	memcpy(ctx->buffer + ctx->buffer_len, pad, 8);
	zx_sha256_block(ctx, ctx->buffer);

	for (i = 0; i < 8; i++) {
		out[i * 4] = (unsigned char) (ctx->state[i] >> 24);
		out[i * 4 + 1] = (unsigned char) (ctx->state[i] >> 16);
		out[i * 4 + 2] = (unsigned char) (ctx->state[i] >> 8);
		out[i * 4 + 3] = (unsigned char) (ctx->state[i]);
	}
}

static void zx_sha256(const unsigned char *data, size_t len, unsigned char out[32])
{
	zx_sha256_ctx ctx;
	zx_sha256_init(&ctx);
	zx_sha256_update(&ctx, data, len);
	zx_sha256_final(&ctx, out);
}

/* The per-installation WRAPPING key: sha256(release_key(32) || fingerprint(32))
 * - used only to unwrap the small ZXK1 key file, never to decrypt an app
 * file directly. `derived` already holds the release key on entry. */
static void zx_sha256_keyed(const unsigned char fingerprint[32], unsigned char derived[32])
{
	unsigned char combined[64];
	memcpy(combined, derived, 32);
	memcpy(combined + 32, fingerprint, 32);
	zx_sha256(combined, 64, derived);
	memset(combined, 0, sizeof(combined));
}

#endif
