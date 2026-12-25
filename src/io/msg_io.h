#pragma once

#include "../utils/socket_compact.h"

#include "../encryption/encrypt.h"
#include "../compression/compress.h"
#include "../protocol/protocol.h"
#include "../utils/net_utils.h"

//--============
// -- STRUCTS
//--============

typedef enum {
	MSG_AGAIN = 1,       // EWOULDBLOCK on flush, or incomplete frame on stream recv
	MSG_OK = 0,
	MSG_ERR_IO = -1,     // disconnect or socket error
	MSG_ERR_FRAME = -2,  // malformed frame / oversized payload / auth failure
	MSG_ERR_FULL = -3,   // ring buf full
} msg_status_t;

/// @brief Persistent receive state for non-blocking framed reads
typedef struct {
	uint8_t raw[HEADER_SIZE + MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD];
	size_t have;
	size_t need;
	int header_parsed;
} msg_rx_t;

//--============
// -- PUBLIC
//--============

/// @brief Serialize and send a complete framed message over a socket
msg_status_t msg_send(socket_t sock, uint8_t type, const void *payload, uint16_t len,
		uint64_t id, uint32_t seq, const uint8_t *key);

/// @brief Read a complete framed message from a blocking socket into buf
msg_status_t msg_recv(socket_t sock, msg_t *buf, size_t bufsz, const uint8_t *key);

/// @brief Incrementally read a framed message from a non-blocking socket
/// @return MSG_OK when out holds a complete decrypted frame, MSG_AGAIN if more bytes are needed
msg_status_t msg_recv_stream(socket_t sock, msg_rx_t *rx, msg_t *out, size_t outsz, const uint8_t *key);

/// @brief Serialize and enqueue a framed message into a client ring buffer (non-blocking)
msg_status_t msg_enqueue(uint8_t *ring, int *head, int *tail, int *pending,
		int ring_size, uint8_t type, const void *payload, uint16_t len,
		uint64_t id, uint32_t seq, const uint8_t *key);

/// @brief Drain as much of the ring as possible via non-blocking send()
msg_status_t msg_flush(socket_t sock, uint8_t *ring, int *head, int *pending, int ring_size);
