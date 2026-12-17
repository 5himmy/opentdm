/**
 * Minimal JSON helpers for the MegaHealth API.
 *
 * Writing: JSON_Escape() makes any Quake 2 string safe to embed inside a JSON
 * string literal. Anything but printable ASCII is emitted as \u00XX,
 * so the output is always valid UTF-8.
 *
 * Reading: only top-level members of a flat JSON object are supported, which
 * is all the API ever returns.
 */
#ifndef G_MH_JSON_H
#define G_MH_JSON_H

#include <stddef.h>

// Returns false if dest was too small (output is still terminated).
qboolean JSON_Escape(char *dest, size_t dest_size, const char *src);

qboolean JSON_GetString(const char *json, const char *key, char *out, size_t out_size);
qboolean JSON_GetBool(const char *json, const char *key, qboolean *out);
qboolean JSON_GetInt(const char *json, const char *key, int *out);

// Reads up to max strings of an array of strings into out (each out_size bytes).
// Returns the number of strings read, or -1 if the key is missing / not an array.
int JSON_GetStringArray(const char *json, const char *key, char *out,
        size_t out_size, int max);

#endif
