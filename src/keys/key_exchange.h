#pragma once

#include <stdint.h>
#include <stddef.h>
#include "../utils/socket_compact.h"

//--============
// -- CONSTS
//--============

#define KEY_EXCHANGE_TIMEOUT_MS 5000
#define KEY_SIZE                32
#define PUBKEY_SIZE             65          // uncompressed P-256 point
#define ECDH_MAGIC              0x314B4345  // ECK1
#define ECDH_KEY_BITS           256         // P-256
#define KX_MSG_SIZE             88          // 72-byte P-256 blob + 16-byte nonce
#define KX_MAC_SIZE             32          // HMAC-SHA256
#define KX_AUTH_SIZE            (2 * KX_MAC_SIZE) // transcript MAC + key-confirm MAC
#define KX_MAX_PSK_LEN          256

#define KX_IO_READ  0
#define KX_IO_WRITE 1

//--============
// -- STRUCTS
//--============

typedef struct {
	void *ctx;			// opaque platform state
	int stage;			// 0 = pubkeys, 1 = PSK auth + key confirmation, 2 = done
	int phase;			// 0 = first I/O of stage, 1 = second I/O of stage
	int first_io;		// KX_IO_WRITE for server, KX_IO_READ for client
	size_t written;
	size_t got;
	uint64_t deadline_ms;
	uint8_t key[KEY_SIZE];
} key_exchange_t;

//--============
// -- PUBLIC
//--============

/// @brief Current monotonic time in milliseconds
uint64_t kx_now_ms(void);

/// @brief Initialize an authenticated, non-blocking ECDH handshake
/// @param kx: Caller-allocated handshake state (free with key_exchange_free)
/// @param is_server: 1 if server, 0 if client
/// @param psk: Pre-shared key used for transcript authentication and HKDF extract
/// @param psk_len: Length of psk (1..KX_MAX_PSK_LEN)
/// @return 0 on success, -1 on failure
int key_exchange_init(key_exchange_t *kx, int is_server,
		const uint8_t *psk, size_t psk_len);

/// @brief Returns 1 when the socket should be polled for POLLOUT, 0 for POLLIN
int key_exchange_wants_write(const key_exchange_t *kx);

/// @brief Returns 1 while the handshake is still in progress, 0 when complete
int key_exchange_in_progress(const key_exchange_t *kx);

/// @brief Advance the handshake by one non-blocking I/O step
/// @return 1 = more I/O needed, 0 = success (key in kx->key), -1 = error/timeout
int key_exchange_step(key_exchange_t *kx, socket_t sock);

/// @brief Run the handshake to completion on a blocking socket (client use)
/// @return 0 on success, -1 on error/timeout
int key_exchange_blocking(socket_t sock, uint8_t key_out[KEY_SIZE], int is_server,
		const uint8_t *psk, size_t psk_len);

/// @brief Cleanse secrets and release resources
void key_exchange_free(key_exchange_t *kx);
