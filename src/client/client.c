#include <string.h>
#include <stdio.h>

#include "client.h"
#include "./input/input.h"
#include "./rendering/render.h"
#include "../keys/key_exchange.h"
#include "../utils/text_sanitize.h"
#include "../utils/upload_url.h"

//--============
// -- PRIVATE
//--============

/// @brief Cache message for reply
static void cache_message(client_state_t *c, uint64_t id, const char *username, const char *text)
{
	cached_msg_t *e = &c->msg_cache[c->msg_cache_next % MSG_CACHE_SIZE];
	e->id = id;
	e->valid = 1;

	snprintf(e->username, MAX_USERNAME, "%s", username);
	snprintf(e->text, MSG_CACHE_SNIP, "%s", text);

	c->msg_cache_next++;
}

/// @brief Get from cache
static const cached_msg_t *cache_lookup(client_state_t *c, uint64_t id)
{
	if (id == 0)
		return NULL;
	for (int i = 0; i < MSG_CACHE_SIZE; i++) {
		if (c->msg_cache[i].valid && c->msg_cache[i].id == id)
			return &c->msg_cache[i];
	}

	return NULL;
}

/// @brief Poll webpage proxy while the client is running
#ifdef _WIN32
static DWORD WINAPI proxy_thread(void *arg)
#else
static void *proxy_thread(void *arg)
#endif
{
	client_state_t *c = (client_state_t *)arg;

	while (client_running_get(c))
		webpage_proxy_poll();

#ifdef _WIN32
	return 0;
#else
	return NULL;
#endif
}

/// @brief Handle client state
#ifdef _WIN32
static DWORD WINAPI recv_thread(void *arg)
#else
static void *recv_thread(void *arg)
#endif
{
	client_state_t *c = (client_state_t *)arg;
	uint8_t buf[HEADER_SIZE + MAX_PAYLOAD];
	msg_t *msg = (msg_t *)buf;

	while (client_running_get(c))
	{
		if (msg_recv(c->sock, msg, sizeof(buf), c->key) != MSG_OK)
		{
			if (client_running_get(c))
				render_system(c, "disconnected from server");
			client_running_set(c, 0);
			break;
		}

		uint32_t seq = ntohl(msg->seq);
		if (seq != c->rx_seq + 1) {
			render_system(c, "replay or out-of-order frame rejected");
			client_running_set(c, 0);
			break;
		}
		c->rx_seq = seq;

		const size_t plen = ntohs(msg->len);

		switch (msg->type)
		{
			case MSG_CHAT:
				{
					const char *username = NULL;
					const char *message = NULL;
					size_t used = payload_get_cstr(msg->payload, plen, &username);
					if (used == 0)
						break;
					if (payload_get_cstr(msg->payload + used, plen - used, &message) == 0)
						break;
					cache_message(c, msg->id, username, message);
					render_message(c, username, message, msg->id, NULL, NULL);
					break;
				}
			case MSG_JOIN:
				{
					const char *name = NULL;
					if (payload_get_cstr(msg->payload, plen, &name) == 0)
						break;
					char notice[MAX_USERNAME + 16];
					snprintf(notice, sizeof(notice), "%s joined", name);
					render_system(c, notice);
					break;
				}
			case MSG_LEAVE:
				{
					const char *name = NULL;
					if (payload_get_cstr(msg->payload, plen, &name) == 0)
						break;
					char notice[MAX_USERNAME + 16];
					snprintf(notice, sizeof(notice), "%s left", name);
					render_system(c, notice);
					break;
				}
			case MSG_RENAME:
				{
					const char *old_name = NULL;
					const char *new_name = NULL;
					size_t used = payload_get_cstr(msg->payload, plen, &old_name);
					if (used == 0)
						break;
					if (payload_get_cstr(msg->payload + used, plen - used, &new_name) == 0)
						break;
					char current[MAX_USERNAME];
					client_get_username(c, current, sizeof(current));
					if (strncmp(old_name, current, MAX_USERNAME) == 0)
						client_set_username(c, new_name);
					char notice[MAX_USERNAME * 2 + 16];
					snprintf(notice, sizeof(notice), "%s renamed to %s", old_name, new_name);
					render_system(c, notice);
					break;
				}
			case MSG_USER_LIST:
				{
					if (plen < 1)
						break;
					uint8_t count = (uint8_t)msg->payload[0];
					const char *cursor = msg->payload + 1;
					size_t remain = plen - 1;
					const char *scan = cursor;
					uint8_t valid = 0;
					for (uint8_t i = 0; i < count; i++) {
						const char *s = NULL;
						size_t u = payload_get_cstr(scan, remain, &s);
						if (u == 0)
							break;
						scan += u;
						remain -= u;
						valid++;
					}
					render_user_list(c, cursor, valid);
					break;
				}
			case MSG_REPLY:
				{
					if (plen < sizeof(uint64_t) + 1)
						break;
					uint64_t reply_id;
					memcpy(&reply_id, msg->payload, sizeof(uint64_t));
					const char *username = NULL;
					const char *message = NULL;
					size_t used = payload_get_cstr(msg->payload + sizeof(uint64_t),
							plen - sizeof(uint64_t), &username);
					if (used == 0)
						break;
					if (payload_get_cstr(msg->payload + sizeof(uint64_t) + used,
								plen - sizeof(uint64_t) - used, &message) == 0)
						break;
					cache_message(c, msg->id, username, message);

					const cached_msg_t *ref = cache_lookup(c, reply_id);
					render_message(c, username, message, msg->id,
							ref ? ref->username : NULL,
							ref ? ref->text : NULL);
					break;
				}
			case MSG_UPLOAD:
				{
					const char *text = NULL;
					if (payload_get_cstr(msg->payload, plen, &text) == 0)
						break;
					if (upload_url_is_valid(msg->payload, plen))
						render_system(c, text);
					else
						render_system(c, "rejected invalid file link");
					break;
				}
			case MSG_PONG:
				break;
			case MSG_ERROR:
				{
					if (plen < 1)
						break;
					render_error(c, (uint8_t)msg->payload[0]);
					break;
				}
			default:
				break;
		}
	}

#ifdef _WIN32
	return 0;
#else
	return NULL;
#endif
}

//--============
// -- PUBLIC
//--============

void client_set_username(client_state_t *c, const char *username)
{
	render_lock(c);
	snprintf(c->username, MAX_USERNAME, "%s", username);
	render_unlock(c);
}

void client_get_username(client_state_t *c, char *dst, size_t dst_size)
{
	render_lock(c);
	snprintf(dst, dst_size, "%s", c->username);
	render_unlock(c);
}

uint32_t client_next_seq(client_state_t *c)
{
	return ++c->send_seq;
}

msg_status_t client_connect(client_state_t *c, const char *host, uint16_t port,
		const char *username, const uint8_t *psk, size_t psk_len)
{
	memset(c, 0, sizeof(client_state_t));
	c->sock = SOCKET_INVALID;
	client_running_set(c, 1);

	if (!psk || psk_len == 0 || psk_len > KX_MAX_PSK_LEN ||
			!username || strlen(username) >= MAX_USERNAME ||
			!text_is_displayable(username))
	{
		fprintf(stderr, "[client]: invalid username or LOCUS_PSK\n");
		return MSG_ERR_FRAME;
	}

	if (socket_init() != 0)
	{
		fprintf(stderr, "[client]: socket initialization failed: %d\n", socket_last_error());
		return MSG_ERR_IO;
	}

	struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM };
	struct addrinfo *res;
	if (getaddrinfo(host, NULL, &hints, &res) != 0)
	{
		fprintf(stderr, "[client]: failed to resolve host: %s\n", host);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	struct sockaddr_in addr = *(struct sockaddr_in *)res->ai_addr;
	addr.sin_port = htons(port);
	freeaddrinfo(res);

	c->sock = socket_open(AF_INET, SOCK_STREAM, 0);
	if (c->sock == SOCKET_INVALID)
	{
		fprintf(stderr, "[client]: socket creation failed: %d\n", socket_last_error());
		socket_cleanup();
		return MSG_ERR_IO;
	}

	if (socket_connect(c->sock, (struct sockaddr *)&addr, sizeof(addr)) == SOCKET_ERROR)
	{
		fprintf(stderr, "[client]: connect failed: %d\n", socket_last_error());
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	if (key_exchange_blocking(c->sock, c->key, 0, psk, psk_len) != 0)
	{
		fprintf(stderr, "[client]: authenticated key exchange failed\n");
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	uint16_t ulen = (uint16_t)(strlen(username) + 1);
	if (msg_send(c->sock, MSG_JOIN, username, ulen, 0, client_next_seq(c), c->key) != MSG_OK)
	{
		fprintf(stderr, "[client]: MSG_JOIN failed\n");
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	uint8_t buf[HEADER_SIZE + MAX_PAYLOAD];
	msg_t *msg = (msg_t *)buf;
	if (msg_recv(c->sock, msg, sizeof(buf), c->key) != MSG_OK)
	{
		fprintf(stderr, "[client]: handshake failed\n");
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	const size_t plen = ntohs(msg->len);
	if (ntohl(msg->seq) != c->rx_seq + 1) {
		fprintf(stderr, "[client]: unexpected handshake sequence\n");
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}
	c->rx_seq = ntohl(msg->seq);

	if (msg->type == MSG_ERROR)
	{
		fprintf(stderr, "[client]: join rejected: 0x%02X\n",
				plen >= 1 ? (uint8_t)msg->payload[0] : 0);
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	const char *welcome = NULL;
	if (msg->type != MSG_WELCOME ||
			payload_get_cstr(msg->payload, plen, &welcome) == 0)
	{
		fprintf(stderr, "[client]: unexpected opcode: 0x%02X\n", msg->type);
		socket_close(c->sock);
		socket_cleanup();
		return MSG_ERR_IO;
	}

	snprintf(c->username, MAX_USERNAME, "%s", username);
	snprintf(c->session_id, MAX_SESSION_ID, "%s", welcome);
	return MSG_OK;
}

void client_run(client_state_t *c)
{
#ifdef _WIN32
	c->hin = GetStdHandle(STD_INPUT_HANDLE);
	c->hout = GetStdHandle(STD_OUTPUT_HANDLE);
	c->render_mutex = CreateMutex(NULL, FALSE, NULL);
	if (c->render_mutex == NULL)
	{
		fprintf(stderr, "[client]: failed to create render mutex\n");
		client_running_set(c, 0);
		return;
	}
#else
	if (pthread_mutex_init(&c->render_mutex, NULL) != 0)
	{
		fprintf(stderr, "[client]: failed to initialize render mutex\n");
		client_running_set(c, 0);
		return;
	}
#endif
	c->render_mutex_initialized = 1;

	render_init(c);
	input_init(c);

#ifdef _WIN32
	HANDLE recv_handle = CreateThread(NULL, 0, recv_thread, c, 0, NULL);
	if (recv_handle == NULL)
	{
		render_system(c, "failed to create recv thread");
		client_running_set(c, 0);
		return;
	}

	HANDLE proxy_handle = CreateThread(NULL, 0, proxy_thread, c, 0, NULL);
	if (proxy_handle == NULL)
	{
		render_system(c, "failed to create proxy thread");
		client_running_set(c, 0);
		WaitForSingleObject(recv_handle, 2000);
		CloseHandle(recv_handle);
		return;
	}

	input_run(c);

	client_running_set(c, 0);
	socket_shutdown(c->sock);
	WaitForSingleObject(recv_handle, 2000);
	WaitForSingleObject(proxy_handle, 2000);
	CloseHandle(recv_handle);
	CloseHandle(proxy_handle);
#else
	pthread_t recv;
	pthread_t proxy;

	if (pthread_create(&recv, NULL, recv_thread, c) != 0)
	{
		render_system(c, "failed to create recv thread");
		client_running_set(c, 0);
		render_cleanup(c);
		return;
	}

	if (pthread_create(&proxy, NULL, proxy_thread, c) != 0)
	{
		render_system(c, "failed to create proxy thread");
		client_running_set(c, 0);
		socket_shutdown(c->sock);
		pthread_join(recv, NULL);
		render_cleanup(c);
		return;
	}

	input_run(c);

	client_running_set(c, 0);
	socket_shutdown(c->sock);

	pthread_join(recv, NULL);
	pthread_join(proxy, NULL);
#endif

	render_cleanup(c);
}

void client_disconnect(client_state_t *c)
{
	if (c->sock != SOCKET_INVALID)
	{
		char name[MAX_USERNAME];
		client_get_username(c, name, sizeof(name));
		msg_send(c->sock, MSG_LEAVE, name, (uint16_t)(strlen(name) + 1),
				0, client_next_seq(c), c->key);
		socket_close(c->sock);
		c->sock = SOCKET_INVALID;
	}

	if (c->render_mutex_initialized)
	{
#ifdef _WIN32
		CloseHandle(c->render_mutex);
#else
		pthread_mutex_destroy(&c->render_mutex);
#endif
		c->render_mutex_initialized = 0;
	}

	socket_cleanup();
}
