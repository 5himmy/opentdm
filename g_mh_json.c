/**
 * Minimal JSON helpers for the MegaHealth API. See g_mh_json.h.
 */
#include <limits.h>

#include "g_local.h"
#include "g_mh_json.h"

static const char hexdigits[] = "0123456789abcdef";

/**
 * Escape src for use inside a JSON string literal (without the quotes).
 */
qboolean JSON_Escape(char *dest, size_t dest_size, const char *src) {
    size_t j = 0;
    const unsigned char *p = (const unsigned char *)src;
    char tmp[7];
    size_t n;

    if (!dest_size) {
        return false;
    }

    for (; *p; p++) {
        unsigned char c = *p;

        if (c == '"' || c == '\\') {
            tmp[0] = '\\';
            tmp[1] = c;
            n = 2;
        } else if (c == '\n') {
            tmp[0] = '\\'; tmp[1] = 'n'; n = 2;
        } else if (c == '\t') {
            tmp[0] = '\\'; tmp[1] = 't'; n = 2;
        } else if (c < 0x20 || c >= 0x7f) {
            tmp[0] = '\\';
            tmp[1] = 'u';
            tmp[2] = '0';
            tmp[3] = '0';
            tmp[4] = hexdigits[c >> 4];
            tmp[5] = hexdigits[c & 15];
            n = 6;
        } else {
            tmp[0] = c;
            n = 1;
        }

        if (j + n >= dest_size) {
            dest[j] = '\0';
            return false;
        }
        memcpy(dest + j, tmp, n);
        j += n;
    }

    dest[j] = '\0';
    return true;
}

static const char *JSON_SkipWS(const char *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
        p++;
    }
    return p;
}

static int JSON_HexValue(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/**
 * Parse a string literal starting at p (which must point at '"').
 * Decoded text goes to out (may be NULL to just skip). Code points above
 * 0xFF can't be represented in a Q2 string and become '?'.
 * Returns pointer just past the closing quote, or NULL on error.
 */
static const char *JSON_ParseString(const char *p, char *out, size_t out_size) {
    size_t j = 0;

    if (*p != '"') {
        return NULL;
    }
    p++;

    while (*p && *p != '"') {
        int c = (unsigned char)*p++;

        if (c == '\\') {
            char e = *p++;
            switch (e) {
            case '"': c = '"'; break;
            case '\\': c = '\\'; break;
            case '/': c = '/'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'n': c = '\n'; break;
            case 'r': c = '\r'; break;
            case 't': c = '\t'; break;
            case 'u': {
                int i, v = 0;
                for (i = 0; i < 4; i++) {
                    int h = JSON_HexValue(p[i]);
                    if (h < 0) {
                        return NULL;
                    }
                    v = (v << 4) | h;
                }
                p += 4;
                c = v <= 0xff ? v : '?';
                break;
            }
            default:
                return NULL;
            }
        }

        if (out && j + 1 < out_size) {
            out[j++] = (char)c;
        }
    }

    if (*p != '"') {
        return NULL;
    }

    if (out && out_size) {
        out[j] = '\0';
    }
    return p + 1;
}

/**
 * Skip over any JSON value. Returns pointer past it or NULL on error.
 */
static const char *JSON_SkipValue(const char *p, int depth) {
    p = JSON_SkipWS(p);

    if (depth > 16) {
        return NULL;
    }

    if (*p == '"') {
        return JSON_ParseString(p, NULL, 0);
    }

    if (*p == '{' || *p == '[') {
        char close = (*p == '{') ? '}' : ']';
        p = JSON_SkipWS(p + 1);
        if (*p == close) {
            return p + 1;
        }
        for (;;) {
            if (close == '}') {
                p = JSON_ParseString(JSON_SkipWS(p), NULL, 0);
                if (!p) {
                    return NULL;
                }
                p = JSON_SkipWS(p);
                if (*p != ':') {
                    return NULL;
                }
                p++;
            }
            p = JSON_SkipValue(p, depth + 1);
            if (!p) {
                return NULL;
            }
            p = JSON_SkipWS(p);
            if (*p == ',') {
                p++;
                continue;
            }
            if (*p == close) {
                return p + 1;
            }
            return NULL;
        }
    }

    // number / true / false / null
    if (!*p) {
        return NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' '
            && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

/**
 * Find a top-level member of an object, return pointer to its value.
 */
static const char *JSON_FindKey(const char *json, const char *key) {
    const char *p;
    char name[64];

    if (!json) {
        return NULL;
    }

    p = JSON_SkipWS(json);
    if (*p != '{') {
        return NULL;
    }
    p = JSON_SkipWS(p + 1);

    while (*p == '"') {
        p = JSON_ParseString(p, name, sizeof(name));
        if (!p) {
            return NULL;
        }
        p = JSON_SkipWS(p);
        if (*p != ':') {
            return NULL;
        }
        p = JSON_SkipWS(p + 1);

        if (!strcmp(name, key)) {
            return p;
        }

        p = JSON_SkipValue(p, 1);
        if (!p) {
            return NULL;
        }
        p = JSON_SkipWS(p);
        if (*p != ',') {
            return NULL;
        }
        p = JSON_SkipWS(p + 1);
    }

    return NULL;
}

qboolean JSON_GetString(const char *json, const char *key, char *out, size_t out_size) {
    const char *p = JSON_FindKey(json, key);

    if (!p || *p != '"') {
        return false;
    }
    return JSON_ParseString(p, out, out_size) != NULL;
}

qboolean JSON_GetBool(const char *json, const char *key, qboolean *out) {
    const char *p = JSON_FindKey(json, key);

    if (!p) {
        return false;
    }
    if (!strncmp(p, "true", 4)) {
        *out = true;
        return true;
    }
    if (!strncmp(p, "false", 5)) {
        *out = false;
        return true;
    }
    return false;
}

qboolean JSON_GetInt(const char *json, const char *key, int *out) {
    const char *p = JSON_FindKey(json, key);
    char *end;
    long v;

    if (!p) {
        return false;
    }
    v = strtol(p, &end, 10);
    if (end == p || v < INT_MIN || v > INT_MAX) {
        return false;
    }
    *out = (int)v;
    return true;
}

int JSON_GetStringArray(const char *json, const char *key, char *out,
        size_t out_size, int max) {
    const char *p = JSON_FindKey(json, key);
    int count = 0;

    if (!p || *p != '[') {
        return -1;
    }

    p = JSON_SkipWS(p + 1);
    if (*p == ']') {
        return 0;
    }

    for (;;) {
        if (*p != '"') {
            return -1;
        }
        p = JSON_ParseString(p, count < max ? out + count * out_size : NULL,
                out_size);
        if (!p) {
            return -1;
        }
        if (count < max) {
            count++;
        }
        p = JSON_SkipWS(p);
        if (*p == ',') {
            p = JSON_SkipWS(p + 1);
            continue;
        }
        if (*p == ']') {
            return count;
        }
        return -1;
    }
}
