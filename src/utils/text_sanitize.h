#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

//--============
// -- PRIVATE
//--============

/// @brief Decode one UTF-8 code point; returns 0 on invalid sequence
static inline int utf8_decode(const char *s, size_t len, uint32_t *cp, size_t *used)
{
	if (len == 0 || !s)
		return 0;

	unsigned char c0 = (unsigned char)s[0];
	if (c0 < 0x80) {
		*cp = c0;
		*used = 1;
		return 1;
	}

	size_t n;
	uint32_t value;
	uint32_t min_value;
	if ((c0 & 0xE0) == 0xC0) {
		n = 2; value = c0 & 0x1Fu; min_value = 0x80u;
	} else if ((c0 & 0xF0) == 0xE0) {
		n = 3; value = c0 & 0x0Fu; min_value = 0x800u;
	} else if ((c0 & 0xF8) == 0xF0) {
		n = 4; value = c0 & 0x07u; min_value = 0x10000u;
	} else {
		return 0;
	}

	if (len < n)
		return 0;
	for (size_t i = 1; i < n; i++) {
		unsigned char ci = (unsigned char)s[i];
		if ((ci & 0xC0) != 0x80)
			return 0;
		value = (value << 6) | (ci & 0x3Fu);
	}
	if (value < min_value || value > 0x10FFFFu || (value >= 0xD800u && value <= 0xDFFFu))
		return 0;

	*cp = value;
	*used = n;
	return 1;
}

/// @brief Control / format code points that must never reach a terminal or username field
static inline int utf8_unsafe_codepoint(uint32_t cp)
{
	if (cp < 0x20u || cp == 0x7Fu)
		return 1;					/* C0 controls + DEL (incl. ESC) */
	if (cp >= 0x80u && cp <= 0x9Fu)
		return 1;					/* C1 controls (incl. U+009B CSI) */
	if (cp == 0x061Cu || cp == 0x200Eu || cp == 0x200Fu || cp == 0xFEFFu)
		return 1;					/* bidi marks / BOM */
	if (cp >= 0x2028u && cp <= 0x202Eu)
		return 1;					/* line separators + bidi overrides */
	if (cp >= 0x2066u && cp <= 0x2069u)
		return 1;					/* bidi isolates */
	return 0;
}

//--============
// -- PUBLIC
//--============

/// @brief Strip control/format characters (C0, DEL, C1, bidi) from UTF-8 text
static inline void sanitize_terminal_text(char *dst, size_t dst_size, const char *src)
{
	size_t j = 0;
	if (dst_size == 0)
		return;
	if (!src) {
		dst[0] = '\0';
		return;
	}

	size_t len = strlen(src);
	for (size_t i = 0; i < len;) {
		uint32_t cp = 0;
		size_t used = 0;
		if (utf8_decode(src + i, len - i, &cp, &used) && !utf8_unsafe_codepoint(cp)) {
			if (j + used + 1 > dst_size)
				break;
			memcpy(dst + j, src + i, used);
			j += used;
			i += used;
		} else {
			i++;
		}
	}
	dst[j] = '\0';
}

/// @brief Validate that a NUL-terminated string contains only displayable characters
/// @return 1 if safe to use as a username, 0 otherwise
static inline int text_is_displayable(const char *src)
{
	if (!src || src[0] == '\0')
		return 0;

	size_t len = strlen(src);
	for (size_t i = 0; i < len;) {
		uint32_t cp = 0;
		size_t used = 0;
		if (!utf8_decode(src + i, len - i, &cp, &used) || utf8_unsafe_codepoint(cp))
			return 0;
		i += used;
	}
	if (src[0] == ' ' || src[len - 1] == ' ')
		return 0;
	return 1;
}
