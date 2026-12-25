#include "key_exchange.h"
#include "../encryption/encrypt.h"

#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <bcrypt.h>
#else
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/params.h>
#include <sys/time.h>
#include <limits.h>
#endif

//--============
// -- CONSTS
//--============

#define KX_PREFIX        "LOCUS-KX-v2"
#define KX_PREFIX_LEN    (sizeof(KX_PREFIX) - 1)
#define KX_INFO          "LOCUS-KEY-v2"
#define KX_INFO_LEN      (sizeof(KX_INFO) - 1)
#define KX_KC            "LOCUS-KC-v2"
#define KX_KC_LEN        (sizeof(KX_KC) - 1)
#define KX_TRANSCRIPT_LEN (KX_PREFIX_LEN + 2 * KX_MSG_SIZE)
#define KX_NONCE_OFFSET  72
#define KX_NONCE_SIZE    16

//--============
// -- PRIVATE STATE
//--============

typedef struct {
	uint8_t local[KX_MSG_SIZE];
	uint8_t peer[KX_MSG_SIZE];
	uint8_t psk[KX_MAX_PSK_LEN];
	size_t psk_len;
	int is_server;
	uint8_t shared[KEY_SIZE];
	uint8_t prk[KEY_SIZE];
	uint8_t thash[KEY_SIZE];
	uint8_t transcript[KX_TRANSCRIPT_LEN];
	uint8_t session_key[KEY_SIZE];
	uint8_t send_auth[KX_AUTH_SIZE];
	uint8_t recv_auth[KX_AUTH_SIZE];
#ifdef _WIN32
	BCRYPT_ALG_HANDLE ecdh_alg;
	BCRYPT_ALG_HANDLE hash_alg;
	BCRYPT_KEY_HANDLE keypair;
	BCRYPT_KEY_HANDLE peer_key;
	BCRYPT_SECRET_HANDLE secret;
#else
	EVP_PKEY_CTX *keygen_ctx;
	EVP_PKEY_CTX *peer_ctx;
	EVP_PKEY_CTX *derive_ctx;
	EVP_PKEY *keypair;
	EVP_PKEY *peer_key;
	BIGNUM *x;
	BIGNUM *y;
#endif
} kx_ctx_t;

//--============
// -- PRIVATE HELPERS
//--============

static void kx_build_transcript(kx_ctx_t *ctx, int is_server)
{
	const uint8_t *server_msg = is_server ? ctx->local : ctx->peer;
	const uint8_t *client_msg = is_server ? ctx->peer : ctx->local;
	memcpy(ctx->transcript, KX_PREFIX, KX_PREFIX_LEN);
	memcpy(ctx->transcript + KX_PREFIX_LEN, server_msg, KX_MSG_SIZE);
	memcpy(ctx->transcript + KX_PREFIX_LEN + KX_MSG_SIZE, client_msg, KX_MSG_SIZE);
}

#ifdef _WIN32
static int kx_hash_init(BCRYPT_ALG_HANDLE *alg, BCRYPT_HASH_HANDLE *hash,
		LPCWSTR name, const uint8_t *key, size_t key_len)
{
	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(alg, name, NULL, 0)))
		return 0;
	if (!BCRYPT_SUCCESS(BCryptCreateHash(*alg, hash, NULL, 0,
					(PUCHAR)key, key ? (ULONG)key_len : 0, 0))) {
		BCryptCloseAlgorithmProvider(*alg, 0);
		*alg = NULL;
		return 0;
	}
	return 1;
}

static int kx_hash_finish(BCRYPT_ALG_HANDLE *alg, BCRYPT_HASH_HANDLE *hash,
		const void *data, size_t data_len, uint8_t out[KEY_SIZE])
{
	int ok = BCRYPT_SUCCESS(BCryptHashData(*hash, (PUCHAR)data, (ULONG)data_len, 0)) &&
		BCRYPT_SUCCESS(BCryptFinishHash(*hash, out, KEY_SIZE, 0));
	BCryptDestroyHash(*hash);
	*hash = NULL;
	BCryptCloseAlgorithmProvider(*alg, 0);
	*alg = NULL;
	return ok;
}

static int hmac_sha256(const uint8_t *key, size_t key_len,
		const void *data, size_t data_len, uint8_t out[KEY_SIZE])
{
	BCRYPT_ALG_HANDLE alg = NULL;
	BCRYPT_HASH_HANDLE hash = NULL;
	if (data_len > ULONG_MAX || key_len > ULONG_MAX)
		return 0;
	if (!kx_hash_init(&alg, &hash, BCRYPT_HMAC_SHA256_ALGORITHM, key, key_len))
		return 0;
	return kx_hash_finish(&alg, &hash, data, data_len, out);
}

static int sha256(const void *data, size_t data_len, uint8_t out[KEY_SIZE])
{
	BCRYPT_ALG_HANDLE alg = NULL;
	BCRYPT_HASH_HANDLE hash = NULL;
	if (data_len > ULONG_MAX)
		return 0;
	if (!kx_hash_init(&alg, &hash, BCRYPT_SHA256_ALGORITHM, NULL, 0))
		return 0;
	return kx_hash_finish(&alg, &hash, data, data_len, out);
}

static void kx_platform_free(kx_ctx_t *ctx)
{
	if (ctx->secret) BCryptDestroySecret(ctx->secret);
	if (ctx->peer_key) BCryptDestroyKey(ctx->peer_key);
	if (ctx->keypair) BCryptDestroyKey(ctx->keypair);
	if (ctx->ecdh_alg) BCryptCloseAlgorithmProvider(ctx->ecdh_alg, 0);
	ctx->secret = NULL;
	ctx->peer_key = NULL;
	ctx->keypair = NULL;
	ctx->ecdh_alg = NULL;
}

static int kx_platform_init(kx_ctx_t *ctx)
{
	uint8_t *blob = ctx->local;
	ULONG pubkey_len = 0;

	if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&ctx->ecdh_alg,
					BCRYPT_ECDH_P256_ALGORITHM, NULL, 0)))
		return 0;
	if (!BCRYPT_SUCCESS(BCryptGenerateKeyPair(ctx->ecdh_alg, &ctx->keypair,
					ECDH_KEY_BITS, 0)) ||
			!BCRYPT_SUCCESS(BCryptFinalizeKeyPair(ctx->keypair, 0)))
		return 0;
	if (!BCRYPT_SUCCESS(BCryptExportKey(ctx->keypair, NULL, BCRYPT_ECCPUBLIC_BLOB,
					NULL, 0, &pubkey_len, 0)) || pubkey_len != KX_NONCE_OFFSET)
		return 0;
	if (!BCRYPT_SUCCESS(BCryptExportKey(ctx->keypair, NULL, BCRYPT_ECCPUBLIC_BLOB,
					blob, KX_NONCE_OFFSET, &pubkey_len, 0)) ||
			pubkey_len != KX_NONCE_OFFSET)
		return 0;
	if (!secure_random(blob + KX_NONCE_OFFSET, KX_NONCE_SIZE))
		return 0;
	return 1;
}

static int kx_platform_validate_peer(const kx_ctx_t *ctx)
{
	BCRYPT_ECCKEY_BLOB hdr;
	memcpy(&hdr, ctx->peer, sizeof(hdr));
	return hdr.dwMagic == BCRYPT_ECDH_PUBLIC_P256_MAGIC && hdr.cbKey == KEY_SIZE;
}

static int kx_platform_derive(kx_ctx_t *ctx)
{
	if (!kx_platform_validate_peer(ctx))
		return 0;
	if (!BCRYPT_SUCCESS(BCryptImportKeyPair(ctx->ecdh_alg, NULL, BCRYPT_ECCPUBLIC_BLOB,
					&ctx->peer_key, (PUCHAR)ctx->peer, KX_NONCE_OFFSET, 0)))
		return 0;
	/* Extract the raw 32-byte P-256 shared secret */
	if (!BCRYPT_SUCCESS(BCryptSecretAgreement(ctx->keypair, ctx->peer_key,
					&ctx->secret, 0)))
		return 0;
	ULONG secret_len = 0;
	if (!BCRYPT_SUCCESS(BCryptDeriveKey(ctx->secret, BCRYPT_KDF_RAW_SECRET, NULL,
				ctx->shared, KEY_SIZE, &secret_len, 0)) || secret_len != KEY_SIZE)
		return 0;
	/* CNG returns the raw secret little-endian; normalize to big-endian */
	for (size_t i = 0; i < KEY_SIZE / 2; i++) {
		uint8_t tmp = ctx->shared[i];
		ctx->shared[i] = ctx->shared[KEY_SIZE - 1 - i];
		ctx->shared[KEY_SIZE - 1 - i] = tmp;
	}
	return 1;
}
#else
static int hmac_sha256(const uint8_t *key, size_t key_len,
		const void *data, size_t data_len, uint8_t out[KEY_SIZE])
{
	unsigned int len = 0;
	if (key_len > INT_MAX || data_len > INT_MAX)
		return 0;
	return HMAC(EVP_sha256(), key, (int)key_len, data, data_len, out, &len) != NULL &&
		len == KEY_SIZE;
}

static int sha256(const void *data, size_t data_len, uint8_t out[KEY_SIZE])
{
	unsigned int len = 0;
	if (data_len > INT_MAX)
		return 0;
	return EVP_Digest(data, data_len, out, &len, EVP_sha256(), NULL) == 1 &&
		len == KEY_SIZE;
}

static void write_u32_le(uint8_t *dst, uint32_t value)
{
	dst[0] = (uint8_t)value;
	dst[1] = (uint8_t)(value >> 8);
	dst[2] = (uint8_t)(value >> 16);
	dst[3] = (uint8_t)(value >> 24);
}

static uint32_t read_u32_le(const uint8_t *src)
{
	return (uint32_t)src[0] | ((uint32_t)src[1] << 8) |
		((uint32_t)src[2] << 16) | ((uint32_t)src[3] << 24);
}

static void kx_platform_free(kx_ctx_t *ctx)
{
	EVP_PKEY_CTX_free(ctx->derive_ctx);
	EVP_PKEY_CTX_free(ctx->peer_ctx);
	EVP_PKEY_CTX_free(ctx->keygen_ctx);
	EVP_PKEY_free(ctx->peer_key);
	EVP_PKEY_free(ctx->keypair);
	BN_free(ctx->x);
	BN_free(ctx->y);
	ctx->derive_ctx = NULL;
	ctx->peer_ctx = NULL;
	ctx->keygen_ctx = NULL;
	ctx->peer_key = NULL;
	ctx->keypair = NULL;
	ctx->x = NULL;
	ctx->y = NULL;
}

static int kx_platform_init(kx_ctx_t *ctx)
{
	uint8_t *blob = ctx->local;
	char group_name[] = "prime256v1";

	ctx->keygen_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!ctx->keygen_ctx || EVP_PKEY_keygen_init(ctx->keygen_ctx) <= 0 ||
			EVP_PKEY_CTX_set_group_name(ctx->keygen_ctx, group_name) <= 0 ||
			EVP_PKEY_generate(ctx->keygen_ctx, &ctx->keypair) <= 0)
		return 0;
	if (EVP_PKEY_get_bn_param(ctx->keypair, OSSL_PKEY_PARAM_EC_PUB_X, &ctx->x) != 1 ||
			EVP_PKEY_get_bn_param(ctx->keypair, OSSL_PKEY_PARAM_EC_PUB_Y, &ctx->y) != 1)
		return 0;
	write_u32_le(blob, ECDH_MAGIC);
	write_u32_le(blob + sizeof(uint32_t), KEY_SIZE);
	if (BN_bn2binpad(ctx->x, blob + 2 * sizeof(uint32_t), KEY_SIZE) != KEY_SIZE ||
			BN_bn2binpad(ctx->y, blob + 2 * sizeof(uint32_t) + KEY_SIZE, KEY_SIZE) != KEY_SIZE)
		return 0;
	return secure_random(blob + KX_NONCE_OFFSET, KX_NONCE_SIZE);
}

static int kx_platform_validate_peer(const kx_ctx_t *ctx)
{
	return read_u32_le(ctx->peer) == ECDH_MAGIC &&
		read_u32_le(ctx->peer + sizeof(uint32_t)) == KEY_SIZE;
}

static int kx_platform_derive(kx_ctx_t *ctx)
{
	if (!kx_platform_validate_peer(ctx))
		return 0;

	uint8_t peer_public[1 + 2 * KEY_SIZE];
	char group_name[] = "prime256v1";
	peer_public[0] = 0x04;
	memcpy(peer_public + 1, ctx->peer + 2 * sizeof(uint32_t), 2 * KEY_SIZE);
	OSSL_PARAM peer_params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0),
		OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, peer_public, sizeof(peer_public)),
		OSSL_PARAM_construct_end()
	};
	ctx->peer_ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
	if (!ctx->peer_ctx || EVP_PKEY_fromdata_init(ctx->peer_ctx) <= 0 ||
			EVP_PKEY_fromdata(ctx->peer_ctx, &ctx->peer_key, EVP_PKEY_PUBLIC_KEY, peer_params) <= 0)
		return 0;
	ctx->derive_ctx = EVP_PKEY_CTX_new(ctx->keypair, NULL);
	if (!ctx->derive_ctx || EVP_PKEY_derive_init(ctx->derive_ctx) <= 0 ||
			EVP_PKEY_derive_set_peer(ctx->derive_ctx, ctx->peer_key) <= 0)
		return 0;
	size_t shared_len = sizeof(ctx->shared);
	return EVP_PKEY_derive(ctx->derive_ctx, ctx->shared, &shared_len) == 1 &&
		shared_len == KEY_SIZE;
}
#endif

//--============
// -- PUBLIC
//--============

uint64_t kx_now_ms(void)
{
#ifdef _WIN32
	return (uint64_t)GetTickCount64();
#else
	struct timeval tv;
	gettimeofday(&tv, NULL);
	return (uint64_t)tv.tv_sec * 1000u + (uint64_t)(tv.tv_usec / 1000);
#endif
}

int key_exchange_init(key_exchange_t *kx, int is_server,
		const uint8_t *psk, size_t psk_len)
{
	if (!kx || !psk || psk_len == 0 || psk_len > KX_MAX_PSK_LEN)
		return -1;
	memset(kx, 0, sizeof(*kx));
	kx->ctx = NULL;
	kx->stage = 0;
	kx->first_io = is_server ? KX_IO_WRITE : KX_IO_READ;
	kx->phase = 0;
	kx->deadline_ms = kx_now_ms() + KEY_EXCHANGE_TIMEOUT_MS;

	kx_ctx_t *ctx = (kx_ctx_t *)calloc(1, sizeof(kx_ctx_t));
	if (!ctx)
		return -1;
	kx->ctx = ctx;
	ctx->is_server = is_server;
	memcpy(ctx->psk, psk, psk_len);
	ctx->psk_len = psk_len;

	if (!kx_platform_init(ctx)) {
		key_exchange_free(kx);
		return -1;
	}
	return 0;
}

int key_exchange_wants_write(const key_exchange_t *kx)
{
	if (!kx)
		return 0;
	return kx->first_io == KX_IO_WRITE ? kx->phase == 0 : kx->phase == 1;
}

int key_exchange_in_progress(const key_exchange_t *kx)
{
	return kx && kx->ctx != NULL && kx->stage < 2;
}

/// @brief Derive the session key from the ECDH secret and authenticated transcript
static int kx_derive_session_key(kx_ctx_t *ctx)
{
	uint8_t info[KX_INFO_LEN + KEY_SIZE + 1];
	memcpy(info, KX_INFO, KX_INFO_LEN);
	memcpy(info + KX_INFO_LEN, ctx->thash, KEY_SIZE);
	info[KX_INFO_LEN + KEY_SIZE] = 0x01;

	if (!kx_platform_derive(ctx))
		return 0;
	if (!hmac_sha256(ctx->psk, ctx->psk_len, ctx->shared, KEY_SIZE, ctx->prk))
		return 0;
	return hmac_sha256(ctx->prk, KEY_SIZE, info, sizeof(info), ctx->session_key);
}

/// @brief Compute role-separated key-confirmation MAC for self or peer
static int kx_kc_mac(const kx_ctx_t *ctx, int for_peer, uint8_t out[KX_MAC_SIZE])
{
	uint8_t kc_input[KX_KC_LEN + KEY_SIZE + 1];
	memcpy(kc_input, KX_KC, KX_KC_LEN);
	memcpy(kc_input + KX_KC_LEN, ctx->thash, KEY_SIZE);
	kc_input[KX_KC_LEN + KEY_SIZE] = (uint8_t)(for_peer ? (ctx->is_server ? 2 : 1)
			: (ctx->is_server ? 1 : 2));
	return hmac_sha256(ctx->session_key, KEY_SIZE, kc_input, sizeof(kc_input), out);
}

int key_exchange_step(key_exchange_t *kx, socket_t sock)
{
	if (!kx || !kx->ctx)
		return -1;
	if (kx->stage >= 2)
		return 0;
	if (kx_now_ms() >= kx->deadline_ms)
		return -1;

	kx_ctx_t *ctx = (kx_ctx_t *)kx->ctx;
	int is_server = (kx->first_io == KX_IO_WRITE);
	const uint8_t *out_buf = (kx->stage == 0) ? ctx->local : ctx->send_auth;
	uint8_t *in_buf = (kx->stage == 0) ? ctx->peer : ctx->recv_auth;
	size_t stage_len = (kx->stage == 0) ? KX_MSG_SIZE : KX_AUTH_SIZE;

	/* Server: write then read; client: read then write */
	int is_write = is_server ? (kx->phase == 0) : (kx->phase == 1);
	if (is_write) {
		while (kx->written < stage_len) {
			int s = socket_send(sock, out_buf + kx->written,
					(int)(stage_len - kx->written), 0);
			if (s == SOCKET_ERROR) {
				if (socket_would_block(socket_last_error()))
					return 1;
				return -1;
			}
			if (s == 0)
				return -1;
			kx->written += (size_t)s;
		}
		kx->written = 0;
	} else {
		while (kx->got < stage_len) {
			int r = socket_recv(sock, in_buf + kx->got, (int)(stage_len - kx->got), 0);
			if (r == SOCKET_ERROR) {
				if (socket_would_block(socket_last_error()))
					return 1;
				return -1;
			}
			if (r == 0)
				return -1;
			kx->got += (size_t)r;
		}
		kx->got = 0;

		/* Authenticate/derive as soon as both public blobs are available */
		if (kx->stage == 0) {
			if (!kx_platform_validate_peer(ctx))
				return -1;
			kx_build_transcript(ctx, is_server);
			if (!sha256(ctx->transcript, KX_TRANSCRIPT_LEN, ctx->thash) ||
					!kx_derive_session_key(ctx) ||
					!hmac_sha256(ctx->psk, ctx->psk_len, ctx->transcript,
						KX_TRANSCRIPT_LEN, ctx->send_auth) ||
					!kx_kc_mac(ctx, 0, ctx->send_auth + KX_MAC_SIZE))
				return -1;
		} else {
			uint8_t expected[KX_AUTH_SIZE];
			if (!hmac_sha256(ctx->psk, ctx->psk_len, ctx->transcript,
						KX_TRANSCRIPT_LEN, expected) ||
					!kx_kc_mac(ctx, 1, expected + KX_MAC_SIZE) ||
					!ct_equal(ctx->recv_auth, expected, KX_AUTH_SIZE))
				return -1;
			memcpy(kx->key, ctx->session_key, KEY_SIZE);
		}
	}

	if (kx->phase == 0) {
		kx->phase = 1;
		return 1;
	}
	kx->phase = 0;
	kx->stage++;
	return kx->stage >= 2 ? 0 : 1;
}

int key_exchange_blocking(socket_t sock, uint8_t key_out[KEY_SIZE], int is_server,
		const uint8_t *psk, size_t psk_len)
{
	key_exchange_t kx;
	if (key_exchange_init(&kx, is_server, psk, psk_len) != 0)
		return -1;

	int rc = -1;
	while (key_exchange_in_progress(&kx)) {
		uint64_t now = kx_now_ms();
		if (now >= kx.deadline_ms)
			goto cleanup;
		int timeout_ms = (int)(kx.deadline_ms - now);

		socket_pollfd_t pfd;
		pfd.fd = sock;
		pfd.events = key_exchange_wants_write(&kx) ? SOCKET_POLLOUT : SOCKET_POLLIN;
		pfd.revents = 0;
		int pr = socket_poll(&pfd, 1, timeout_ms);
		if (pr == SOCKET_ERROR) {
#ifndef _WIN32
			if (socket_last_error() == EINTR)
				continue;
#endif
			goto cleanup;
		}
		if (pr == 0)
			goto cleanup;

		int step = key_exchange_step(&kx, sock);
		if (step < 0)
			goto cleanup;
		if (step == 0) {
			memcpy(key_out, kx.key, KEY_SIZE);
			rc = 0;
			goto cleanup;
		}
	}

cleanup:
	key_exchange_free(&kx);
	return rc;
}

void key_exchange_free(key_exchange_t *kx)
{
	if (!kx || !kx->ctx)
		return;
	kx_ctx_t *ctx = (kx_ctx_t *)kx->ctx;
	kx_platform_free(ctx);
#ifdef _WIN32
	SecureZeroMemory(ctx->psk, sizeof(ctx->psk));
	SecureZeroMemory(ctx->shared, sizeof(ctx->shared));
	SecureZeroMemory(ctx->prk, sizeof(ctx->prk));
	SecureZeroMemory(ctx->session_key, sizeof(ctx->session_key));
	SecureZeroMemory(ctx->send_auth, sizeof(ctx->send_auth));
	SecureZeroMemory(ctx->recv_auth, sizeof(ctx->recv_auth));
#else
	OPENSSL_cleanse(ctx->psk, sizeof(ctx->psk));
	OPENSSL_cleanse(ctx->shared, sizeof(ctx->shared));
	OPENSSL_cleanse(ctx->prk, sizeof(ctx->prk));
	OPENSSL_cleanse(ctx->session_key, sizeof(ctx->session_key));
	OPENSSL_cleanse(ctx->send_auth, sizeof(ctx->send_auth));
	OPENSSL_cleanse(ctx->recv_auth, sizeof(ctx->recv_auth));
#endif
	free(ctx);
	kx->ctx = NULL;
	memset(kx->key, 0, KEY_SIZE);
}
