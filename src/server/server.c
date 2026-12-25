#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include "server.h"
#include "../keys/key_exchange.h"
#include "../encryption/encrypt.h"
#include "../utils/text_sanitize.h"
#include "../utils/upload_url.h"

//--================
// -- PRIVATE STATE
//--================

static server_client_t clients[MAX_CLIENTS];
static socket_pollfd_t pfds[MAX_CLIENTS + 1]; // + 1 = listener
static int nfds = 1;						  // pfds[0] = listener
static uint64_t msg_id = 1;

//--============
// -- PRIVATE
//--============

/// @brief Check if element is in array
/// @return 0 on find, -1 else
static int element_in_array(uint8_t element, const uint8_t array[], uint8_t sizeof_array)
{
	for (size_t i = 0; i < sizeof_array; i++) {
		if (element == array[i])
			return 0;
	}

	return -1;
}

/// @brief Generate cryptographically random session ID (a-z, 0-9)
static int session_id_generate(char *out)
{
	static const char alphanum[] = "abcdefghijklmnopqrstuvwxyz0123456789";
	uint8_t raw[64];
	size_t pos = 0;
	size_t i = 0;

	while (i < SESSION_ID_LEN) {
		if (pos == sizeof(raw)) {
			if (!secure_random(raw, sizeof(raw)))
				return 0;
			pos = 0;
		}
		uint8_t b = raw[pos++];
		if (b >= 252) /* 252 = 7 * 36; reject to avoid modulo bias */
			continue;
		out[i++] = alphanum[b % 36];
	}
	out[SESSION_ID_LEN] = '\0';
	return 1;
}

/// @brief Username taken
/// @return 0 if free, 1 if taken
static int username_taken(const char *username)
{
	for (int i = 0; i < MAX_CLIENTS; i++)
	{
		if (clients[i].sock == SOCKET_INVALID || !clients[i].joined)
			continue;

		if (strncmp(clients[i].username, username, MAX_USERNAME) == 0)
			return 1;
	}

	return 0;
}

/// @brief Get client based on the socket
static server_client_t *client_by_sock(socket_t sock)
{
	for (int i = 0; i < MAX_CLIENTS; i++)
	{
		if (clients[i].sock == sock)
			return &clients[i];
	}

	return NULL;
}

/// @brief Mark client as writable for flushing
static void client_mark_writable(server_client_t *c)
{
	for (int i = 1; i < nfds; i++) {
		if (pfds[i].fd == c->sock) {
			pfds[i].events |= POLLOUT;
			return;
		}
	}
}

/// @brief Flush client ring buffer
static msg_status_t client_flush(server_client_t *c)
{
	return msg_flush(c->sock, c->sendbuf, &c->send_head, &c->send_len, SEND_BUF_SIZE);
}

static int client_has_pending(server_client_t *c)
{
	return c->send_len > 0;
}

/// @brief Queue a message with a per-client monotonic sequence number
static msg_status_t client_enqueue(server_client_t *c, uint8_t type, const void *payload, uint16_t len, uint64_t id)
{
	msg_status_t s = msg_enqueue(c->sendbuf, &c->send_head, &c->send_tail, &c->send_len,
			SEND_BUF_SIZE, type, payload, len, id, ++c->tx_seq, c->key);
	if (s != MSG_OK)
		return s;

	if (client_flush(c) == MSG_ERR_IO)
		return MSG_ERR_IO;

	if (client_has_pending(c))
		client_mark_writable(c);

	return MSG_OK;
}

/// @brief Enforce per-client inbound message rate limit; returns 1 if exceeded
static int client_rate_exceeded(server_client_t *c, uint16_t plen, uint64_t now)
{
	if (now - c->rate_window_ms >= RATE_WINDOW_MS) {
		c->rate_window_ms = now;
		c->rate_msgs = 0;
		c->rate_bytes = 0;
	}
	c->rate_msgs++;
	c->rate_bytes += (uint32_t)plen + HEADER_SIZE;
	return c->rate_msgs > MAX_MSGS_PER_WINDOW || c->rate_bytes > MAX_BYTES_PER_WINDOW;
}

//--============
// -- PUBLIC
//--============

int client_add(socket_t sock, const uint8_t *psk, size_t psk_len)
{
	int sndbuf = 256 * 1024;
	socket_set_option(sock, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	for (int i = 0; i < MAX_CLIENTS; i++)
	{
		if (clients[i].sock != SOCKET_INVALID)
			continue;

		memset(&clients[i], 0, sizeof(clients[i]));
		clients[i].sock = sock;
		clients[i].joined = 0;
		clients[i].send_head = 0;
		clients[i].send_tail = 0;
		clients[i].send_len = 0;
		clients[i].rate_window_ms = kx_now_ms();
		clients[i].handshake_done_ms = clients[i].rate_window_ms;

		if (set_socket_nonblocking(sock) != 0) {
			clients[i].sock = SOCKET_INVALID;
			socket_close(sock);
			return -1;
		}

		if (key_exchange_init(&clients[i].kx, 1, psk, psk_len) != 0) {
			clients[i].sock = SOCKET_INVALID;
			socket_close(sock);
			return -1;
		}

		pfds[nfds].fd = sock;
		pfds[nfds].events = key_exchange_wants_write(&clients[i].kx)
			? SOCKET_POLLOUT : SOCKET_POLLIN;
		pfds[nfds].revents = 0;
		nfds++;

		return i;
	}

	socket_close(sock);

	return -1;
}

void client_remove(socket_t sock)
{
	server_client_t *c = client_by_sock(sock);
	if (c == NULL)
		return;

	int was_joined = c->joined;
	char leave_name[MAX_USERNAME];
	if (was_joined)
		snprintf(leave_name, sizeof(leave_name), "%s", c->username);

	key_exchange_free(&c->kx);
	socket_close(sock);
	memset(c, 0, sizeof(server_client_t));
	c->sock = SOCKET_INVALID;

	for (int i = 1; i < nfds; i++)
	{
		if (pfds[i].fd != sock)
			continue;
		pfds[i] = pfds[nfds - 1];
		nfds--;
		i--;
		break;
	}

	if (was_joined)
		broadcast(sock, MSG_LEAVE, leave_name, (uint16_t)(strlen(leave_name) + 1), 0);
}

void broadcast(socket_t sender_sock, uint8_t type, const void *payload, uint16_t len, uint64_t id)
{
	static const uint8_t include_sender_opcodes[] = {
		MSG_CHAT, MSG_JOIN, MSG_RENAME, MSG_REPLY
	};

	for (int i = 0; i < MAX_CLIENTS; i++)
	{
		if (clients[i].sock == SOCKET_INVALID)
			continue;
		if (clients[i].sock == sender_sock &&
				element_in_array(type, include_sender_opcodes,
					sizeof(include_sender_opcodes) / sizeof(include_sender_opcodes[0])) != 0)
			continue;
		if (!clients[i].joined)
			continue;

		msg_status_t status = client_enqueue(&clients[i], type, payload, len, id);
		if (status == MSG_ERR_IO || status == MSG_ERR_FULL)
			client_remove(clients[i].sock);
	}
}

void client_handle(server_client_t *c)
{
	uint8_t buf[HEADER_SIZE + MAX_PAYLOAD];
	msg_t *msg = (msg_t *)buf;

	for (;;) {
		msg_status_t s = msg_recv_stream(c->sock, &c->rx, msg, sizeof(buf), c->key);
		if (s == MSG_AGAIN)
			return;
		if (s != MSG_OK) {
			client_remove(c->sock);
			return;
		}

		const size_t plen = ntohs(msg->len);
		uint32_t rx_seq = ntohl(msg->seq);
		if (rx_seq != c->rx_seq + 1 ||
				client_rate_exceeded(c, (uint16_t)plen, kx_now_ms())) {
			client_remove(c->sock);
			return;
		}
		c->rx_seq = rx_seq;

		if (plen == 0) {
			error_code_t err = ERR_BAD_FRAME;
			client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
			return;
		}

		if (!c->joined && msg->type != MSG_JOIN)
		{
			error_code_t err = ERR_NOT_JOINED;
			client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
			return;
		}

		switch (msg->type)
		{
			case MSG_JOIN:
				{
					if (c->joined) {
						error_code_t err = ERR_BAD_FRAME;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					const char *username = NULL;
					if (payload_get_cstr(msg->payload, plen, &username) == 0
							|| strlen(username) >= MAX_USERNAME
							|| !text_is_displayable(username))
					{
						error_code_t err = ERR_USERNAME_INVALID;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					if (username_taken(username))
					{
						error_code_t err = ERR_USERNAME_TAKEN;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					if (!session_id_generate(c->session_id)) {
						client_remove(c->sock);
						return;
					}
					snprintf(c->username, MAX_USERNAME, "%s", username);
					c->joined = 1;
					client_enqueue(c, MSG_WELCOME, c->session_id,
							(uint16_t)strlen(c->session_id) + 1, 0);
					broadcast(c->sock, MSG_JOIN, c->username,
							(uint16_t)strlen(c->username) + 1, 0);
					break;
				}
			case MSG_CHAT:
				{
					const char *wire_user = NULL;
					const char *msg_text = NULL;
					size_t used = payload_get_cstr(msg->payload, plen, &wire_user);
					if (used == 0)
						break;
					if (payload_get_cstr(msg->payload + used, plen - used, &msg_text) == 0)
						break;

					int ulen = (int)strlen(c->username) + 1;
					int mlen = (int)strlen(msg_text) + 1;
					char payload[MAX_USERNAME + MAX_PAYLOAD];
					if ((size_t)ulen + (size_t)mlen > sizeof(payload))
						break;
					memcpy(payload, c->username, (size_t)ulen);
					memcpy(payload + ulen, msg_text, (size_t)mlen);
					uint64_t mid = msg_id++;
					broadcast(c->sock, MSG_CHAT, payload, (uint16_t)(ulen + mlen), mid);
					break;
				}
			case MSG_LEAVE:
				{
					client_remove(c->sock);
					return;
				}
			case MSG_RENAME:
				{
					const char *old_ignore = NULL;
					const char *new_name = NULL;
					size_t used = payload_get_cstr(msg->payload, plen, &old_ignore);
					if (used == 0)
						break;
					if (payload_get_cstr(msg->payload + used, plen - used, &new_name) == 0
							|| strlen(new_name) >= MAX_USERNAME
							|| !text_is_displayable(new_name))
					{
						error_code_t err = ERR_USERNAME_INVALID;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					if (username_taken(new_name))
					{
						error_code_t err = ERR_USERNAME_TAKEN;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					char payload[MAX_USERNAME * 2];
					int olen = (int)strlen(c->username) + 1;
					memcpy(payload, c->username, (size_t)olen);
					snprintf(payload + olen, MAX_USERNAME, "%s", new_name);
					snprintf(c->username, MAX_USERNAME, "%s", new_name);
					broadcast(c->sock, MSG_RENAME, payload,
							(uint16_t)(olen + strlen(new_name) + 1), 0);
					break;
				}
			case MSG_USER_LIST_REQ:
				{
					char payload[MAX_PAYLOAD];
					uint8_t count = 0;
					int offset = 1;
					for (int i = 0; i < MAX_CLIENTS; i++)
					{
						if (clients[i].sock == SOCKET_INVALID)
							continue;
						if (!clients[i].joined)
							continue;
						int ulen = (int)strlen(clients[i].username) + 1;
						if (offset + ulen > (int)sizeof(payload) || count == 255)
							break;
						memcpy(payload + offset, clients[i].username, (size_t)ulen);
						offset += ulen;
						count++;
					}
					payload[0] = (char)count;
					client_enqueue(c, MSG_USER_LIST, payload, (uint16_t)offset, 0);
					break;
				}
			case MSG_REPLY:
				{
					if (plen < sizeof(uint64_t) + 1)
						break;
					uint64_t reply_id;
					memcpy(&reply_id, msg->payload, sizeof(uint64_t));
					if (reply_id == 0 || reply_id >= msg_id)
						break;

					const char *msg_text = NULL;
					if (payload_get_cstr(msg->payload + sizeof(uint64_t),
								plen - sizeof(uint64_t), &msg_text) == 0)
						break;

					int ulen = (int)strlen(c->username) + 1;
					int mlen = (int)strlen(msg_text) + 1;
					char payload[sizeof(uint64_t) + MAX_USERNAME + MAX_PAYLOAD];
					if (sizeof(uint64_t) + (size_t)ulen + (size_t)mlen > sizeof(payload))
						break;
					memcpy(payload, &reply_id, sizeof(uint64_t));
					memcpy(payload + sizeof(uint64_t), c->username, (size_t)ulen);
					memcpy(payload + sizeof(uint64_t) + ulen, msg_text, (size_t)mlen);
					uint64_t mid = msg_id++;
					broadcast(c->sock, MSG_REPLY, payload,
							(uint16_t)(sizeof(uint64_t) + ulen + mlen), mid);
					break;
				}
			case MSG_UPLOAD:
				{
					if (!upload_url_is_valid(msg->payload, plen)) {
						error_code_t err = ERR_BAD_FRAME;
						client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
						return;
					}
					broadcast(c->sock, MSG_UPLOAD, msg->payload, (uint16_t)plen, 0);
					break;
				}
			case MSG_PING:
				{
					client_enqueue(c, MSG_PONG, NULL, 0, 0);
					break;
				}
			default:
				{
					error_code_t err = ERR_BAD_FRAME;
					client_enqueue(c, MSG_ERROR, &err, sizeof(err), 0);
					return;
				}
		}
	}
}

/// @brief Initialize sockets, bind, listen, and enter poll loop
void server_run(void)
{
	const char *psk = getenv("LOCUS_PSK");
	if (!psk || psk[0] == '\0' || strlen(psk) > KX_MAX_PSK_LEN) {
		fprintf(stderr, "[server]: LOCUS_PSK must be set (1..%d bytes)\n", KX_MAX_PSK_LEN);
		return;
	}

	if (socket_init() != 0)
	{
		fprintf(stderr, "[server]: socket initialization failed: %d\n", socket_last_error());
		return;
	}

	socket_t listener = socket_open(AF_INET, SOCK_STREAM, 0);
	if (listener == SOCKET_INVALID)
	{
		fprintf(stderr, "[server]: socket creation failed: %d\n", socket_last_error());
		socket_cleanup();
		return;
	}

	int opt = 1;
	if (socket_set_option(listener, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) == SOCKET_ERROR)
	{
		fprintf(stderr, "[server]: setsockopt failed: %d\n", socket_last_error());
		socket_close(listener);
		socket_cleanup();
		return;
	}

	struct sockaddr_in addr = {
		.sin_family = AF_INET,
		.sin_port = htons(SERVER_PORT),
		.sin_addr.s_addr = INADDR_ANY,
	};

	if (socket_bind(listener, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR)
	{
		fprintf(stderr, "[server]: bind failed: %d\n", socket_last_error());
		socket_close(listener);
		socket_cleanup();
		return;
	}

	if (socket_listen(listener, SOMAXCONN) == SOCKET_ERROR)
	{
		fprintf(stderr, "[server]: listen failed: %d\n", socket_last_error());
		socket_close(listener);
		socket_cleanup();
		return;
	}

	for (int i = 0; i < MAX_CLIENTS; i++)
		clients[i].sock = SOCKET_INVALID;

	pfds[0].fd = listener;
	pfds[0].events = SOCKET_POLLIN;

	printf("[server]: listening on port %d\n", SERVER_PORT);

	for (;;)
	{
		if (socket_poll(pfds, nfds, 1000) == SOCKET_ERROR)
		{
			fprintf(stderr, "[server]: socket poll failed: %d\n", socket_last_error());
			break;
		}

		if (pfds[0].revents & SOCKET_POLLIN)
		{
			socket_t sock = socket_accept(listener);
			if (sock == SOCKET_INVALID)
			{
				fprintf(stderr, "[server]: accept failed: %d\n", socket_last_error());
				continue;
			}
			if (client_add(sock, (const uint8_t *)psk, strlen(psk)) == -1)
				fprintf(stderr, "[server]: max clients reached\n");
		}

		uint64_t now = kx_now_ms();
		for (int i = nfds - 1; i >= 1; --i)
		{
			socket_t fd = pfds[i].fd;
			server_client_t *c = client_by_sock(fd);
			if (!c) continue;

			if (c->kx.ctx != NULL) {
				if (now >= c->kx.deadline_ms) {
					client_remove(fd);
					continue;
				}
				if (pfds[i].revents & (SOCKET_POLLHUP | SOCKET_POLLERR | SOCKET_POLLNVAL)) {
					client_remove(fd);
					continue;
				}
				if (pfds[i].revents & (SOCKET_POLLIN | SOCKET_POLLOUT)) {
					int step = key_exchange_step(&c->kx, fd);
					if (step < 0) {
						client_remove(fd);
						continue;
					}
					if (step == 0) {
						memcpy(c->key, c->kx.key, KEY_SIZE);
						key_exchange_free(&c->kx);
						c->kx.stage = 2;
						c->handshake_done_ms = now;
						pfds[i].events = SOCKET_POLLIN;
						continue;
					}
					pfds[i].events = key_exchange_wants_write(&c->kx)
						? SOCKET_POLLOUT : SOCKET_POLLIN;
				}
				continue;
			}

			if (!c->joined && now - c->handshake_done_ms >= JOIN_TIMEOUT_MS) {
				client_remove(fd);
				continue;
			}

			if (pfds[i].revents & (SOCKET_POLLHUP | SOCKET_POLLERR | SOCKET_POLLNVAL)) {
				client_remove(fd);
				continue;
			}

			if (pfds[i].revents & SOCKET_POLLIN)
				client_handle(c);

			if (c->sock == SOCKET_INVALID)
				continue;

			if (client_flush(c) == MSG_ERR_IO) {
				client_remove(fd);
				continue;
			}

			pfds[i].events = SOCKET_POLLIN | (client_has_pending(c) ? SOCKET_POLLOUT : 0);
		}
	}

	socket_close(listener);
	socket_cleanup();
}
