#pragma once

#include <stdint.h>
#include <stddef.h>

//--============
// -- CONSTS
//--============

#define ENCRYPT_OVERHEAD 28	// AES_IV_SIZE + AES_TAG_SIZE

#define AES_KEY_SIZE 32
#define AES_IV_SIZE 12
#define AES_TAG_SIZE 16

//--============
// -- PUBLIC
//--============

/// @brief Encrypt data using AES-256-GCM
/// @param key: 32-byte encryption key
/// @param src: Plaintext input
/// @param srcSize: Size of plaintext
/// @param dst: Destination buffer (must be srcSize + ENCRYPT_OVERHEAD bytes)
/// @param dstCapacity: Size of destination buffer
/// @param aad
/// @param aad_len
/// @return size_t: Size of encrypted output (srcSize + ENCRYPT_OVERHEAD), 0 on error
size_t encrypt_data(const uint8_t *key, const void *src, size_t srcSize,
		void *dst, size_t dstCapacity,
		const void *aad, size_t aad_len);

/// @brief Decrypt data using AES-256-GCM
/// @param key: 32-byte encryption key
/// @param src: Encrypted input (with IV and TAG prefix)
/// @param srcSize: Size of encrypted input
/// @param dst: Destination buffer (must be srcSize - ENCRYPT_OVERHEAD bytes)
/// @param dstCapacity: Size of destination buffer
/// @param aad
/// @param aad_len
/// @return size_t: Size of decrypted output, (size_t)-1 on error or auth failure
size_t decrypt_data(const uint8_t *key, const void *src, size_t srcSize,
		void *dst, size_t dstCapacity,
		const void *aad, size_t aad_len);

/// @brief Fill a buffer with cryptographically secure random bytes
/// @return 1 on success, 0 on failure
int secure_random(void *dst, size_t len);

/// @brief Constant-time byte buffer comparison
/// @return 1 if equal, 0 otherwise
int ct_equal(const void *a, const void *b, size_t len);
