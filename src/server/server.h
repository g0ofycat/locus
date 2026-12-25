#pragma once

#include "../utils/socket_compact.h"
#include "../protocol/protocol.h"
#include "../io/msg_io.h"
#include "../keys/key_exchange.h"

//--============
// -- CONSTS
//--============

#define SESSION_ID_LEN 20

#define MAX_CLIENTS 256
#define SERVER_PORT 6969

#define SEND_BUF_SIZE 65536

#define JOIN_TIMEOUT_MS     10000
#define RATE_WINDOW_MS      1000
#define MAX_MSGS_PER_WINDOW 30
#define MAX_BYTES_PER_WINDOW 32768

//--============
// -- STRUCTS
//--============

typedef struct {
	uint8_t sendbuf[SEND_BUF_SIZE]; // ring buf so socket non-blocking
	uint8_t key[KEY_SIZE];          // encryption
	char session_id[MAX_SESSION_ID];
	char username[MAX_USERNAME];
	socket_t sock;
	int joined;	// (0, 1)
	int send_head;
	int send_tail;
	int send_len;
	key_exchange_t kx;      // authenticated handshake state (ctx == NULL when done)
	msg_rx_t rx;            // non-blocking frame receive state
	uint64_t handshake_done_ms;
	uint64_t rate_window_ms;
	uint32_t rate_msgs;
	uint32_t rate_bytes;
	uint32_t tx_seq;        // server -> client sequence number
	uint32_t rx_seq;        // client -> server last accepted sequence number
} server_client_t;

//--============
// -- PUBLIC
//--============

/// @brief Add a newly accepted socket to the client list and start its handshake
/// @return Index on success, -1 if full or init failed
int client_add(socket_t sock, const uint8_t *psk, size_t psk_len);

/// @brief Remove a client by socket, broadcasts MSG_LEAVE to others
void client_remove(socket_t sock);

/// @brief Broadcast a framed message to all joined clients (excluding sender for most opcodes)
/// @param sender_sock: Pass SOCKET_INVALID to broadcast to everyone
void broadcast(socket_t sender_sock, uint8_t type, const void *payload, uint16_t len, uint64_t id);

/// @brief Read and dispatch available frames from a client
void client_handle(server_client_t *c);

/// @brief Initialize sockets, bind, listen, and enter poll loop (requires LOCUS_PSK)
void server_run(void);
