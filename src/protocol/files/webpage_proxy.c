#ifndef _WIN32
#define _DEFAULT_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "webpage_proxy.h"
#include "../../encryption/encrypt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#include <io.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

//--============
// -- CONSTS
//--============

#define SECURITY_HEADERS \
	"Cache-Control: no-store\r\n" \
	"X-Content-Type-Options: nosniff\r\n" \
	"Referrer-Policy: no-referrer\r\n" \
	"Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'\r\n"

//--============
// -- PRIVATE
//--============

struct shared_file {
	char nonce[WEBPAGE_NONCE_SIZE + 1];
	char filename[256];
	uint32_t id;
	uint8_t *data;
	size_t size;
	uint64_t expires_at;
	bool active;
};

static int active_port = WEBPAGE_PROXY_PORT;
static struct mg_mgr mgr;
static struct shared_file shared_files[MAX_SHARED_FILES];
static uint32_t next_id;
static bool initialized;
static char upload_root[4096];
static size_t upload_root_len;

#ifdef _WIN32
static CRITICAL_SECTION shared_files_mutex;
#else
static pthread_mutex_t shared_files_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif

static void shared_files_lock(void)
{
#ifdef _WIN32
	EnterCriticalSection(&shared_files_mutex);
#else
	pthread_mutex_lock(&shared_files_mutex);
#endif
}

static void shared_files_unlock(void)
{
#ifdef _WIN32
	LeaveCriticalSection(&shared_files_mutex);
#else
	pthread_mutex_unlock(&shared_files_mutex);
#endif
}

static void expire_files(void)
{
	uint64_t now = mg_millis();

	for (size_t i = 0; i < MAX_SHARED_FILES; i++)
	{
		struct shared_file *file = &shared_files[i];

		if (file->active && now >= file->expires_at)
		{
			free(file->data);
			file->data = NULL;
			file->size = 0;
			file->active = false;
			file->nonce[0] = '\0';
		}
	}
}

static bool id_is_active(uint32_t id)
{
	for (size_t i = 0; i < MAX_SHARED_FILES; i++)
		if (shared_files[i].active && shared_files[i].id == id)
			return true;
	return false;
}

static uint32_t allocate_id(void)
{
	for (;;) {
		uint32_t id = next_id++;
		if (!id_is_active(id))
			return id;
	}
}

static int fill_nonce_hex(char out[WEBPAGE_NONCE_SIZE + 1])
{
	uint8_t raw[WEBPAGE_NONCE_SIZE / 2];
	if (!secure_random(raw, sizeof(raw)))
		return 0;

	static const char hex[] = "0123456789abcdef";
	for (size_t i = 0; i < sizeof(raw); i++) {
		out[i * 2]     = hex[raw[i] >> 4];
		out[i * 2 + 1] = hex[raw[i] & 0xf];
	}
	out[WEBPAGE_NONCE_SIZE] = '\0';
	return 1;
}

static void sanitize_content_disposition_filename(char *dst, size_t dst_size, const char *src)
{
	size_t j = 0;
	if (dst_size == 0)
		return;
	for (size_t i = 0; src[i] != '\0' && j + 1 < dst_size; i++) {
		unsigned char ch = (unsigned char)src[i];
		if (ch < 0x20 || ch == 0x7F || ch == '"' || ch == '\\' || ch == ';')
			continue;
		dst[j++] = (char)ch;
	}
	if (j == 0) {
		const char *fallback = "download";
		while (*fallback && j + 1 < dst_size)
			dst[j++] = *fallback++;
	}
	dst[j] = '\0';
}

static int host_allowed(struct mg_http_message *hm, int port)
{
	struct mg_str *host = mg_http_get_header(hm, "Host");
	if (!host)
		return 0;

	char expected[64];
	snprintf(expected, sizeof(expected), "localhost:%d", port);
	if (mg_strcasecmp(*host, mg_str(expected)) == 0)
		return 1;

	snprintf(expected, sizeof(expected), "127.0.0.1:%d", port);
	return mg_strcasecmp(*host, mg_str(expected)) == 0;
}

/// @brief Resolve and confine file_path to upload_root, returning a canonical path
static int resolve_confined_path(const char *file_path, char *out, size_t out_size)
{
	if (!file_path || !out || out_size == 0)
		return 0;

#ifdef _WIN32
	if (_fullpath(out, file_path, out_size) == NULL)
		return 0;
	DWORD attrs = GetFileAttributesA(out);
	if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT))
		return 0;
#else
	if (realpath(file_path, out) == NULL)
		return 0;
#endif

	if (upload_root_len == 0)
		return 0;
#ifdef _WIN32
	int root_is_drive = (upload_root_len == 3 && upload_root[1] == ':' &&
			upload_root[2] == '\\');
#else
	int root_is_drive = 0;
#endif
	if (!(upload_root_len == 1 && upload_root[0] == '/') && !root_is_drive) {
		char sep = out[upload_root_len];
		if (strncmp(out, upload_root, upload_root_len) != 0 ||
				(sep != '/' && sep != '\\'))
			return 0;
	}
	return 1;
}

static void handle_request(struct mg_connection *c, int ev, void *ev_data)
{
	if (ev != MG_EV_HTTP_MSG) return;

	struct mg_http_message *hm = (struct mg_http_message *)ev_data;

	if (!host_allowed(hm, active_port)) {
		mg_http_reply(c, 403, SECURITY_HEADERS, "Forbidden\n");
		return;
	}

	size_t path_len = hm->uri.len;
	for (size_t i = 0; i < hm->uri.len; i++) {
		if (hm->uri.buf[i] == '?') {
			path_len = i;
			break;
		}
	}
	char probe[8];
	int has_id = mg_http_get_var(&hm->query, "id", probe, sizeof(probe)) > 0;
	int is_file_route = has_id && ((path_len == 1 && hm->uri.buf[0] == '/') ||
		(path_len == 6 && memcmp(hm->uri.buf, "/files", 6) == 0));

	if (is_file_route)
	{
		char id_text[32];
		char nonce_text[WEBPAGE_NONCE_SIZE + 1];
		int n_id = mg_http_get_var(&hm->query, "id", id_text, sizeof id_text);
		int n_nonce = mg_http_get_var(&hm->query, "nonce", nonce_text, sizeof nonce_text);

		if (n_id <= 0 || (size_t)n_id >= sizeof id_text || n_nonce != WEBPAGE_NONCE_SIZE)
		{
			mg_http_reply(c, 400, SECURITY_HEADERS, "Missing or invalid id/nonce\n");
			return;
		}

		shared_files_lock();
		expire_files();

		for (size_t i = 0; i < MAX_SHARED_FILES; i++)
		{
			struct shared_file *file = &shared_files[i];
			char expected_id[32];

			if (!file->active)
				continue;

			snprintf(expected_id, sizeof expected_id, "%u", file->id);
			if ((size_t)n_id != strlen(expected_id) || memcmp(id_text, expected_id, n_id) != 0)
				continue;
			if (!ct_equal(nonce_text, file->nonce, WEBPAGE_NONCE_SIZE))
				continue;

			char header_buf[600];
			int n = snprintf(header_buf, sizeof(header_buf),
					"HTTP/1.1 200 OK\r\n"
					"Content-Type: application/octet-stream\r\n"
					"Content-Length: %llu\r\n"
					"Content-Disposition: attachment; filename=\"%s\"\r\n"
					SECURITY_HEADERS "\r\n",
					(unsigned long long)file->size, file->filename);
			if (n < 0 || (size_t)n >= sizeof(header_buf)) {
				shared_files_unlock();
				mg_http_reply(c, 500, SECURITY_HEADERS, "Internal error\n");
				return;
			}
			mg_send(c, header_buf, strlen(header_buf));
			if (mg_strcasecmp(hm->method, mg_str("HEAD")) != 0 && file->size > 0)
				mg_send(c, file->data, file->size);
			shared_files_unlock();
			return;
		}

		shared_files_unlock();

		mg_http_reply(c, 404, SECURITY_HEADERS, "File not found or link expired\n");
		return;
	}

#ifdef LOCUS_WEB_ROOT
	const char *root_dir = LOCUS_WEB_ROOT;
#else
	char cwd[1024];
	static char full_webpage_path[1200] = {0};

	if (full_webpage_path[0] == '\0' && getcwd(cwd, sizeof(cwd)) != NULL) {
		snprintf(full_webpage_path, sizeof(full_webpage_path),
				"%s/src/protocol/files/webpage", cwd);
	}
	const char *root_dir = full_webpage_path[0] != '\0'
		? full_webpage_path
		: "/src/protocol/files/webpage";
#endif

	struct mg_http_serve_opts opts = {
		.root_dir = root_dir,
		.extra_headers = SECURITY_HEADERS
	};

	mg_http_serve_dir(c, hm, &opts);
}

//--============
// -- PUBLIC
//--============

int webpage_proxy_init(void)
{
	if (initialized) return 1;

	const char *configured_root = getenv("LOCUS_UPLOAD_DIR");
#ifdef _WIN32
	if (!configured_root || !_fullpath(upload_root, configured_root, sizeof(upload_root)))
		configured_root = _getcwd(upload_root, sizeof(upload_root));
#else
	if (!configured_root || !realpath(configured_root, upload_root))
		configured_root = getcwd(upload_root, sizeof(upload_root));
#endif
	if (!configured_root || !upload_root[0]) {
		fprintf(stderr, "[proxy]: failed to resolve upload directory\n");
		return 0;
	}
	upload_root_len = strlen(upload_root);
	while (upload_root_len > 1 && upload_root[upload_root_len - 1] == '/')
		upload_root[--upload_root_len] = '\0';

#ifdef _WIN32
	InitializeCriticalSection(&shared_files_mutex);
#endif

	mg_log_set(MG_LL_NONE);
	mg_mgr_init(&mgr);

	char listen_url[64];
	struct mg_connection *c = NULL;

	for (int i = 0; i < 1024; i++) {
		active_port = WEBPAGE_PROXY_PORT + i;
		snprintf(listen_url, sizeof(listen_url), "http://127.0.0.1:%d", active_port);

		c = mg_http_listen(&mgr, listen_url, handle_request, NULL);
		if (c != NULL)
			break;
	}

	if (c == NULL) {
		mg_mgr_free(&mgr);
#ifdef _WIN32
		DeleteCriticalSection(&shared_files_mutex);
#endif
		return 0;
	}
	initialized = true;
	return 1;
}

int webpage_proxy_get_port(void)
{
	return active_port;
}

int serve_webpage(const char *file_path, uint32_t *id_out,
		char *nonce_out, size_t nonce_out_len)
{
	if (!initialized || file_path == NULL || id_out == NULL
			|| nonce_out == NULL || nonce_out_len < WEBPAGE_NONCE_SIZE + 1)
		return 0;

	char resolved[4096];
	if (!resolve_confined_path(file_path, resolved, sizeof(resolved)))
		return 0;

	/* Snapshot file bytes now so later symlink/file replacement cannot change content */
#ifdef _WIN32
	FILE *fp = fopen(resolved, "rb");
#else
	int fd = open(resolved, O_RDONLY | O_NOFOLLOW);
	FILE *fp = fd >= 0 ? fdopen(fd, "rb") : NULL;
	if (!fp && fd >= 0)
		close(fd);
#endif
	if (!fp)
		return 0;

	struct stat st;
#ifdef _WIN32
	if (_fstat(_fileno(fp), &st) != 0)
#else
	if (fstat(fileno(fp), &st) != 0)
#endif
	{
		fclose(fp);
		return 0;
	}
	if (!S_ISREG(st.st_mode) || st.st_size < 0 ||
			(uint64_t)st.st_size > MAX_SHARED_FILE_SIZE) {
		fclose(fp);
		return 0;
	}

	size_t size = (size_t)st.st_size;
	uint8_t *data = (uint8_t *)malloc(size > 0 ? size : 1);
	if (!data) {
		fclose(fp);
		return 0;
	}
	if (size > 0 && fread(data, 1, size, fp) != size) {
		free(data);
		fclose(fp);
		return 0;
	}
	fclose(fp);

	char nonce[WEBPAGE_NONCE_SIZE + 1];
	if (!fill_nonce_hex(nonce)) {
		free(data);
		return 0;
	}

	const char *filename = strrchr(resolved, '/');
#ifdef _WIN32
	const char *backslash = strrchr(resolved, '\\');
	if (!filename || (backslash && backslash > filename))
		filename = backslash;
#endif
	filename = filename ? filename + 1 : resolved;
	char safe_name[256];
	sanitize_content_disposition_filename(safe_name, sizeof(safe_name), filename);

	shared_files_lock();
	expire_files();

	size_t slot = MAX_SHARED_FILES;
	for (size_t i = 0; i < MAX_SHARED_FILES; i++)
	{
		if (!shared_files[i].active) {
			slot = i;
			break;
		}
	}
	if (slot == MAX_SHARED_FILES) {
		shared_files_unlock();
		free(data);
		return 0;
	}

	shared_files[slot].id = allocate_id();
	memcpy(shared_files[slot].nonce, nonce, sizeof(nonce));
	snprintf(shared_files[slot].filename, sizeof(shared_files[slot].filename), "%s", safe_name);
	shared_files[slot].data = data;
	shared_files[slot].size = size;
	shared_files[slot].expires_at = mg_millis() + (uint64_t)WEBPAGE_PROXY_TTL * 1000;
	shared_files[slot].active = true;

	*id_out = shared_files[slot].id;
	snprintf(nonce_out, nonce_out_len, "%s", nonce);

	shared_files_unlock();
	return 1;
}

void webpage_proxy_poll(void)
{
	if (!initialized)
		return;
	mg_mgr_poll(&mgr, WEBPAGE_PROXY_POLL_INTERVAL);
	shared_files_lock();
	expire_files();
	shared_files_unlock();
}

void webpage_proxy_free(void)
{
	if (!initialized)
		return;
	shared_files_lock();
	for (size_t i = 0; i < MAX_SHARED_FILES; i++)
	{
		free(shared_files[i].data);
		shared_files[i].data = NULL;
		shared_files[i].size = 0;
		shared_files[i].nonce[0] = '\0';
		shared_files[i].active = false;
	}
	shared_files_unlock();
	mg_mgr_free(&mgr);
	initialized = false;
#ifdef _WIN32
	DeleteCriticalSection(&shared_files_mutex);
#endif
}
