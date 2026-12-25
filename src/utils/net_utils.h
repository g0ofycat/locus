#pragma once

#include "socket_compact.h"

//--============
// -- STRUCTS
//--============

typedef enum {
	IO_OK = 0,
	IO_AGAIN = 1,		// non-blocking socket would block; retry later with preserved state
	IO_ERR = -1,
} io_status_t;

//--============
// -- PUBLIC
//--============

/// @brief Read n bytes from sock into buf (safe for non-blocking sockets)
/// @return IO_OK on success, IO_AGAIN if would block, IO_ERR on disconnect or error
static io_status_t read_exact(socket_t sock, void *buf, size_t n)
{
	size_t received = 0;

	while (received < n) {
		int r = socket_recv(sock, (char *)buf + received, (int)(n - received), 0);
		if (r == SOCKET_ERROR) {
			return socket_would_block(socket_last_error()) ? IO_AGAIN : IO_ERR;
		}
		if (r == 0)
			return IO_ERR;

		received += (size_t)r;
	}

	return IO_OK;
}

/// @brief Write n bytes from buf to sock (safe for non-blocking sockets)
/// @return IO_OK on success, IO_AGAIN if would block, IO_ERR on error
static io_status_t write_exact(socket_t sock, const void *buf, size_t n)
{
	size_t sent = 0;

	while (sent < n) {
		int s = socket_send(sock, (const char *)buf + sent, (int)(n - sent), 0);
		if (s == SOCKET_ERROR) {
			return socket_would_block(socket_last_error()) ? IO_AGAIN : IO_ERR;
		}
		if (s == 0)
			return IO_ERR;

		sent += (size_t)s;
	}

	return IO_OK;
}

/// @brief Get string until null terminator
/// @param *p
/// @param avail
/// @param **out
/// @return bytes consumed
static size_t payload_get_cstr(const char *p, size_t avail, const char **out)
{
	if (avail == 0 || p == NULL)
		return 0;
	for (size_t i = 0; i < avail; i++) {
		if (p[i] == '\0') {
			*out = p;
			return i + 1;
		}
	}
	return 0;
}
