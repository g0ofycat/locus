#pragma once

#include <stddef.h>
#include <string.h>

//--============
// -- CONSTS
//--============

#define UPLOAD_URL_MIN_PORT 7272
#define UPLOAD_URL_MAX_PORT 8295
#define UPLOAD_URL_NONCE_LEN 32

//--============
// -- PUBLIC
//--============

/// @brief Validate a NUL-terminated localhost file-share URL
/// @param s: URL bytes (len includes the trailing NUL)
/// @return 1 if well-formed, 0 otherwise
static inline int upload_url_is_valid(const char *s, size_t len)
{
	if (!s || len == 0 || s[len - 1] != '\0')
		return 0;

	const char prefix[] = "http://localhost:";
	const char mid[] = "/?id=";
	const char amp[] = "&nonce=";
	const size_t plen = strlen(prefix);
	const size_t mlen = strlen(mid);
	const size_t alen = strlen(amp);
	const size_t body = len - 1;

	if (body <= plen || memcmp(s, prefix, plen) != 0)
		return 0;

	size_t i = plen;
	unsigned long port = 0;
	int digits = 0;
	while (i < body && s[i] >= '0' && s[i] <= '9') {
		port = port * 10 + (unsigned long)(s[i] - '0');
		if (port > 100000UL)
			return 0;
		digits++;
		i++;
	}
	if (digits == 0 || port < UPLOAD_URL_MIN_PORT || port > UPLOAD_URL_MAX_PORT)
		return 0;

	if (body - i <= mlen || memcmp(s + i, mid, mlen) != 0)
		return 0;
	i += mlen;

	unsigned long id = 0;
	digits = 0;
	while (i < body && s[i] >= '0' && s[i] <= '9') {
		id = id * 10 + (unsigned long)(s[i] - '0');
		if (id > 0xFFFFFFFFUL)
			return 0;
		digits++;
		i++;
	}
	if (digits == 0)
		return 0;

	if (body - i != alen + UPLOAD_URL_NONCE_LEN || memcmp(s + i, amp, alen) != 0)
		return 0;
	i += alen;

	for (size_t k = 0; k < UPLOAD_URL_NONCE_LEN; k++) {
		char c = s[i + k];
		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
			return 0;
	}
	return 1;
}
