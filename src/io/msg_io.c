#include <string.h>

#include "msg_io.h"
#include "../utils/net_utils.h"

//--============
// -- PRIVATE
//--============

static void ring_write(uint8_t *ring, int *tail, int ring_size, const void *src, int n)
{
	const uint8_t *s = src;

	for (int i = 0; i < n; i++) {
		ring[*tail] = s[i];
		*tail = (*tail + 1) % ring_size;
	}
}

/// @brief Build an authenticated frame into raw (header + encrypted payload)
static msg_status_t msg_build_frame(uint8_t *raw, size_t raw_cap, size_t *raw_len_out,
		uint8_t type, const void *payload, uint16_t len,
		uint64_t id, uint32_t seq, const uint8_t *key)
{
	if (len > MAX_PAYLOAD) return MSG_ERR_FRAME;
	if (len > 0 && payload == NULL) return MSG_ERR_FRAME;
	if (raw_cap < HEADER_SIZE + ENCRYPT_OVERHEAD) return MSG_ERR_FRAME;

	msg_t *msg = (msg_t *)raw;
	msg->id = id;
	msg->type = type;
	msg->seq = htonl(seq);
	msg->timestamp = 0;

	uint8_t compressed[MAX_WIRE_PAYLOAD];
	uint8_t encrypted[MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD];
	const void *pt = NULL;
	size_t pt_len = 0;

	if (len > 0) {
		pt_len = compress_data(payload, len, compressed, sizeof(compressed));
		if (pt_len == 0) return MSG_ERR_FRAME;
		pt = compressed;
	}

	size_t encrypted_len = pt_len + ENCRYPT_OVERHEAD;
	if (encrypted_len > MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD)
		return MSG_ERR_FRAME;
	if (HEADER_SIZE + encrypted_len > raw_cap)
		return MSG_ERR_FRAME;
	msg->len = htons((uint16_t)encrypted_len);

	if (encrypt_data(key, pt, pt_len, encrypted, sizeof(encrypted),
				raw, HEADER_SIZE) != encrypted_len)
		return MSG_ERR_FRAME;

	memcpy(raw + HEADER_SIZE, encrypted, encrypted_len);
	*raw_len_out = HEADER_SIZE + encrypted_len;
	return MSG_OK;
}

/// @brief Authenticate, decrypt, and decompress a complete raw frame into out
static msg_status_t msg_decode_frame(const uint8_t *raw, size_t raw_len,
		msg_t *out, size_t outsz, const uint8_t *key)
{
	if (!raw || !out || !key || outsz < HEADER_SIZE + MAX_PAYLOAD)
		return MSG_ERR_FRAME;
	if (raw_len < HEADER_SIZE + ENCRYPT_OVERHEAD ||
			raw_len > HEADER_SIZE + MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD)
		return MSG_ERR_FRAME;

	uint16_t be_len = 0;
	memcpy(&be_len, raw + MSG_LEN_OFFSET, sizeof(be_len));
	uint16_t payload_len = ntohs(be_len);
	if (payload_len < ENCRYPT_OVERHEAD ||
			payload_len != raw_len - HEADER_SIZE ||
			payload_len > MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD)
		return MSG_ERR_FRAME;

	uint8_t decrypted[MAX_WIRE_PAYLOAD];
	size_t decrypted_len = decrypt_data(key, raw + HEADER_SIZE, payload_len,
			decrypted, sizeof(decrypted), raw, HEADER_SIZE);
	if (decrypted_len == (size_t)-1)
		return MSG_ERR_FRAME;

	memcpy(out, raw, HEADER_SIZE);
	if (decrypted_len == 0) {
		memset(out->payload, 0, 1);
		out->len = 0;
		return MSG_OK;
	}

	uint8_t decompressed[MAX_PAYLOAD];
	size_t decompressed_len = decompressed_data(decompressed, sizeof(decompressed),
			decrypted, decrypted_len);
	if (decompressed_len == 0)
		return MSG_ERR_FRAME;

	memcpy(out->payload, decompressed, decompressed_len);
	if (decompressed_len < MAX_PAYLOAD)
		out->payload[decompressed_len] = '\0';
	out->len = htons((uint16_t)decompressed_len);
	return MSG_OK;
}

//--============
// -- PUBLIC
//--============

msg_status_t msg_send(socket_t sock, uint8_t type, const void *payload, uint16_t len,
		uint64_t id, uint32_t seq, const uint8_t *key)
{
	if (!key) return MSG_ERR_FRAME;
	uint8_t raw[HEADER_SIZE + MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD];
	size_t raw_len = 0;
	msg_status_t s = msg_build_frame(raw, sizeof(raw), &raw_len, type, payload,
			len, id, seq, key);
	if (s != MSG_OK)
		return s;

	return write_exact(sock, raw, raw_len) == IO_OK ? MSG_OK : MSG_ERR_IO;
}

msg_status_t msg_recv(socket_t sock, msg_t *buf, size_t bufsz, const uint8_t *key)
{
	if (!buf || !key || bufsz < HEADER_SIZE + MAX_PAYLOAD)
		return MSG_ERR_FRAME;
	if (read_exact(sock, buf, HEADER_SIZE) != IO_OK)
		return MSG_ERR_IO;

	uint16_t payload_len = ntohs(buf->len);
	if (payload_len < ENCRYPT_OVERHEAD ||
			payload_len > MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD)
		return MSG_ERR_FRAME;

	uint8_t raw[HEADER_SIZE + MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD];
	memcpy(raw, buf, HEADER_SIZE);
	if (read_exact(sock, raw + HEADER_SIZE, payload_len) != IO_OK)
		return MSG_ERR_IO;

	return msg_decode_frame(raw, HEADER_SIZE + (size_t)payload_len, buf, bufsz, key);
}

msg_status_t msg_recv_stream(socket_t sock, msg_rx_t *rx, msg_t *out, size_t outsz, const uint8_t *key)
{
	if (!rx || !out || !key || outsz < HEADER_SIZE + MAX_PAYLOAD)
		return MSG_ERR_FRAME;
	if (rx->need == 0) {
		rx->have = 0;
		rx->need = HEADER_SIZE;
		rx->header_parsed = 0;
	}

	while (rx->have < rx->need) {
		int r = socket_recv(sock, (char *)rx->raw + rx->have,
				(int)(rx->need - rx->have), 0);
		if (r == SOCKET_ERROR) {
			return socket_would_block(socket_last_error()) ? MSG_AGAIN : MSG_ERR_IO;
		}
		if (r == 0)
			return MSG_ERR_IO;
		rx->have += (size_t)r;

		if (!rx->header_parsed && rx->have >= HEADER_SIZE) {
			uint16_t be_len = 0;
			memcpy(&be_len, rx->raw + MSG_LEN_OFFSET, sizeof(be_len));
			uint16_t payload_len = ntohs(be_len);
			if (payload_len < ENCRYPT_OVERHEAD ||
					payload_len > MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD)
				return MSG_ERR_FRAME;
			rx->need = HEADER_SIZE + (size_t)payload_len;
			rx->header_parsed = 1;
		}
	}

	msg_status_t s = msg_decode_frame(rx->raw, rx->have, out, outsz, key);
	rx->have = 0;
	rx->need = HEADER_SIZE;
	rx->header_parsed = 0;
	return s;
}

msg_status_t msg_enqueue(uint8_t *ring, int *head, int *tail, int *pending,
		int ring_size, uint8_t type, const void *payload, uint16_t len,
		uint64_t id, uint32_t seq, const uint8_t *key)
{
	if (!key || !ring || !head || !tail || !pending || ring_size <= 0 || *pending < 0)
		return MSG_ERR_FRAME;

	uint8_t raw[HEADER_SIZE + MAX_WIRE_PAYLOAD + ENCRYPT_OVERHEAD];
	size_t raw_len = 0;
	msg_status_t s = msg_build_frame(raw, sizeof(raw), &raw_len, type, payload,
			len, id, seq, key);
	if (s != MSG_OK)
		return s;

	if (ring_size - *pending < (int)raw_len)
		return MSG_ERR_FULL;

	ring_write(ring, tail, ring_size, raw, (int)raw_len);
	*pending += (int)raw_len;
	return MSG_OK;
}

msg_status_t msg_flush(socket_t sock, uint8_t *ring, int *head, int *pending, int ring_size)
{
	while (*pending > 0) {
		int contiguous = ring_size - *head;
		int to_send = *pending < contiguous ? *pending : contiguous;

		int s = socket_send(sock, ring + *head, to_send, 0);
		if (s == SOCKET_ERROR) {
			return socket_would_block(socket_last_error()) ? MSG_AGAIN : MSG_ERR_IO;
		}
		if (s == 0)
			return MSG_ERR_IO;

		*head = (*head + s) % ring_size;
		*pending -= s;
	}

	return MSG_OK;
}
