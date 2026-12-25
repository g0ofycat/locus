#pragma once

#include "../utils/socket_compact.h"

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <termios.h>
#include <stdatomic.h>
#endif

#include <stddef.h>
#include <stdint.h>

#include "../protocol/protocol.h"
#include "../keys/key_exchange.h"
#include "../protocol/files/webpage_proxy.h"
#include "../io/msg_io.h"
#include "../utils/net_utils.h"

//--============
// -- CONSTS
//--============

#define MSG_CACHE_SIZE 512
#define MSG_CACHE_SNIP 128

#define INPUT_BUF_SIZE 512
#define SERVER_DEFAULT_PORT 6969

#ifdef _WIN32
#define CLIENT_RUNNING_TYPE volatile LONG
#define client_running_get(c) (InterlockedCompareExchange(&(c)->running, 0, 0))
#define client_running_set(c, v) ((void)InterlockedExchange(&(c)->running, (LONG)(v)))
#else
#define CLIENT_RUNNING_TYPE atomic_int
#define client_running_get(c) atomic_load_explicit(&(c)->running, memory_order_acquire)
#define client_running_set(c, v) atomic_store_explicit(&(c)->running, (v), memory_order_release)
#endif

//--============
// -- STRUCTS
//--============

typedef struct {
	uint64_t id;
	int valid;                  // 0 = unused slot
	char username[MAX_USERNAME];
	char text[MSG_CACHE_SNIP];
} cached_msg_t;  // for 0x07

typedef struct {
	cached_msg_t msg_cache[MSG_CACHE_SIZE];
	uint8_t key[KEY_SIZE];                // encryption
	char input_buf[INPUT_BUF_SIZE]; // current line being typed
	char session_id[MAX_SESSION_ID];
	char username[MAX_USERNAME];
#ifdef _WIN32
	HANDLE hin;
	HANDLE hout;
	HANDLE render_mutex;
	DWORD original_mode;
#else
	pthread_mutex_t render_mutex;
	struct termios original_mode;
	int terminal_mode_initialized;
#endif
	socket_t sock;
	int input_len;                  // cursor position / length
	size_t last_input_len;
	int msg_cache_next;             // next msg for reply
	int render_mutex_initialized;
	CLIENT_RUNNING_TYPE running;    // atomic flag for thread shutdown
	uint32_t send_seq;              // client -> server sequence
	uint32_t rx_seq;                // server -> client last accepted sequence
} client_state_t;

//--============
// -- PUBLIC
//--============

/// @brief Connect to server, perform authenticated handshake and MSG_JOIN
msg_status_t client_connect(client_state_t *c, const char *host, uint16_t port,
		const char *username, const uint8_t *psk, size_t psk_len);

/// @brief Launch received + input threads, block until exit
void client_run(client_state_t *c);

/// @brief Send MSG_LEAVE, restore terminal, close socket
void client_disconnect(client_state_t *c);

/// @brief Thread-safe username accessors
void client_set_username(client_state_t *c, const char *username);
void client_get_username(client_state_t *c, char *dst, size_t dst_size);

/// @brief Atomically increment and return the next outbound sequence number
uint32_t client_next_seq(client_state_t *c);
