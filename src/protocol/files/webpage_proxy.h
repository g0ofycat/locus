#pragma once

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>

#include "mongoose.h"

//--============
// -- CONSTS
//--============

#define MAX_SHARED_FILES             1024
#define MAX_SHARED_FILE_SIZE         (16u * 1024u * 1024u)
#define WEBPAGE_PROXY_PORT           7272
#define WEBPAGE_PROXY_TTL            600
#define WEBPAGE_PROXY_POLL_INTERVAL  50
#define WEBPAGE_NONCE_SIZE           32

//--============
// -- PUBLIC
//--============

/// @brief Initialize the loopback webpage proxy (LOCUS_UPLOAD_DIR confines uploads)
/// @return 1 on success, 0 on failure
int webpage_proxy_init(void);

/// @brief Get the active port the webpage proxy is listening on
int webpage_proxy_get_port(void);

/// @brief Snapshot a regular file inside the configured upload directory
int serve_webpage(const char *file_path, uint32_t *id_out,
		char *nonce_out, size_t nonce_out_len);

/// @brief Poll the webpage proxy for incoming HTTP requests
void webpage_proxy_poll(void);

/// @brief Free all resources
void webpage_proxy_free(void);
