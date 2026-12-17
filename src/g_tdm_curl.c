/*
 Copyright (C) 1997-2001 Id Software, Inc.

 This program is free software; you can redistribute it and/or
 modify it under the terms of the GNU General Public License
 as published by the Free Software Foundation; either version 2
 of the License, or (at your option) any later version.

 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.

 See the GNU General Public License for more details.

 You should have received a copy of the GNU General Public License
 along with this program; if not, write to the Free Software
 Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.

 */

//Curl interface functions. OpenTDM can use libcurl to fetch and POST to the
//website, used for downloading configs and uploading stats (todo).
#include "g_local.h"
#include "g_tdm.h"
#include "g_mh.h"
#include "g_mh_json.h"

#ifdef HAVE_CURL

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <unistd.h>
#endif

#include <curl/curl.h>

typedef struct dlhandle_s {
    CURL *curl;
    size_t fileSize;
    size_t position;
    double speed;
    char filePath[1024];
    char URL[2048];
    char *tempBuffer;
    qboolean inuse;
    tdm_download_t *tdm_handle;

    // set for an HTTP_PostJSON request, owned by the slot until it finishes
    char *postData;
    struct curl_slist *postHeaders;
    struct curl_slist *postResolve;
} dlhandle_t;

//we need this high in case a sudden server switch causes a bunch of people
//to connect, we want to be able to download their configs
#define MAX_DOWNLOADS	16

//size limits for configs, must be power of two
#define MAX_DLSIZE	0x100000	// 1 MiB
#define MIN_DLSIZE	0x8000		// 32 KiB

dlhandle_t downloads[MAX_DOWNLOADS];

// largest end of match stats JSON
#define MH_STATS_MAX        65536

// Request/response JSON API calls (MegaHealth network): the response body is
// kept and handed to a callback.
#define MAX_API_REQUESTS    16
// match event batches can hold the full stats
#define MAX_API_PAYLOAD     (1024 * 1024)
#define MAX_API_RESPONSE    8192

typedef struct apirequest_s {
    CURL *curl;
    struct curl_slist *headers;
    char *payload;      // malloc'd, freed when the request is done
    char url[512];
    char response[MAX_API_RESPONSE];
    size_t response_len;
    qboolean overflow;
    edict_t *initiator;
    unsigned uniqueid;
    int ctx;
    http_api_cb_t callback;
    qboolean inuse;
} apirequest_t;

static apirequest_t api_requests[MAX_API_REQUESTS];

// one file upload at a time (match demos)
typedef struct uploadhandle_s {
    CURL *curl;
    struct curl_slist *headers;
    FILE *fp;
    char url[512];
    http_upload_cb_t done;
    qboolean inuse;
} uploadhandle_t;

static uploadhandle_t file_upload;

// pre-resolved DNS for the MegaHealth API (mh_api_url)
static struct curl_slist *mh_resolve_list = NULL;
static struct curl_slist *mh_resolve_old = NULL;    // requests may still use it
static char mh_resolved_url[512];
static time_t mh_resolved_at;       // last try
static qboolean mh_unreachable;     // a request failed since then

// the site may move to another address: look again after a day, or after this
// many seconds if it can't be reached
#define MH_RESOLVE_EVERY    86400
#define MH_RESOLVE_RETRY    300

// the same for the OpenTDM web API (g_http_domain)
#define OTDM_RESOLVE_RETRY  3600

static CURLM *multi = NULL;
static unsigned handleCount = 0;

static char otdm_api_ip[16];
static char hostHeader[64];
static struct curl_slist *http_header_slist;

static time_t last_dns_lookup;

// cached DNS result for g_stats_url, handed to curl via CURLOPT_RESOLVE
static char stats_resolve_url[1024];
static char stats_resolve_entry[384];
static time_t stats_last_dns_lookup;

/**
 * Properly escapes a path with HTTP %encoding. libcurl's function
 * seems to treat '/' and such as illegal chars and encodes almost
 * the entire URL...
 */
static void HTTP_EscapePath(const char *filePath, char *escaped) {
    int i;
    size_t len;
    char *p;

    p = escaped;

    len = strlen(filePath);
    for (i = 0; i < len; i++) {
        if (!isalnum((unsigned char) filePath[i]) &&filePath[i] != ';' && filePath[i] != '/'
                && filePath[i] != '?' && filePath[i] != ':'
                && filePath[i] != '@' && filePath[i] != '&'
                && filePath[i] != '=' && filePath[i] != '+'
                && filePath[i] != '$' && filePath[i] != ','
                && filePath[i] != '[' && filePath[i] != ']'
                && filePath[i] != '-' && filePath[i] != '_'
                && filePath[i] != '.' && filePath[i] != '!'
                && filePath[i] != '~' && filePath[i] != '*'
                && filePath[i] != '\'' && filePath[i] != '('
                && filePath[i] != ')') {
            sprintf(p, "%%%02x", (unsigned char) filePath[i]);
            p += 3;
        } else {
            *p = filePath[i];
            p++;
        }
    }
    p[0] = 0;

    //using ./ in a url is legal, but all browsers condense the path and some IDS / request
    //filtering systems act a bit funky if http requests come in with uncondensed paths.
    len = strlen(escaped);
    p = escaped;
    while ((p = strstr(p, "./"))) {
        memmove(p, p + 2, len - (p - escaped) - 1);
        len -= 2;
    }
}

/**
 * libcurl callback.
 */
static size_t EXPORT HTTP_Recv(void *ptr, size_t size, size_t nmemb,
        void *stream) {
    dlhandle_t *dl;
    size_t new_size, bytes;

    dl = (dlhandle_t*) stream;

    if (!nmemb) {
        return 0;
    }

    if (size > SIZE_MAX / nmemb) {
        goto oversize;
    }

    if (dl->position > MAX_DLSIZE) {
        goto oversize;
    }

    bytes = size * nmemb;
    if (bytes >= MAX_DLSIZE - dl->position) {
        goto oversize;
    }

    //grow buffer in MIN_DLSIZE chunks. +1 for NUL.
    new_size = (dl->position + bytes + MIN_DLSIZE) & ~(MIN_DLSIZE - 1);
    if (new_size > dl->fileSize) {
        char *tmp;

        tmp = dl->tempBuffer;
        dl->tempBuffer = gi.TagMalloc((int) new_size, TAG_GAME);
        if (tmp) {
            memcpy(dl->tempBuffer, tmp, dl->fileSize);
            gi.TagFree(tmp);
        }
        dl->fileSize = new_size;
    }

    memcpy(dl->tempBuffer + dl->position, ptr, bytes);
    dl->position += bytes;
    dl->tempBuffer[dl->position] = 0;

    return bytes;

    oversize: gi.dprintf(
            "Suspiciously large file while trying to download %s!\n", dl->URL);
    return 0;
}

/**
 *
 */
int EXPORT CURL_Debug(CURL *c, curl_infotype type, char *data, size_t size,
        void *ptr) {
    if (type == CURLINFO_TEXT) {
        char buff[4096];
        if (size > sizeof(buff) - 1) {
            size = sizeof(buff) - 1;
        }
        Q_strncpy(buff, data, size);
        gi.dprintf("  OpenTDM HTTP DEBUG: %s", buff);
        if (!strchr(buff, '\n')) {
            gi.dprintf("\n");
        }
    }
    return 0;
}

/**
 * Resolve the g_http_domain and cache it, so we don't do DNS
 * lookups at critical times (eg mid match).
 */
void HTTP_ResolveOTDMServer(void) {
    if (!g_http_enabled->value) {
        return;
    }

    //re-resolve if its been more than one day since we last did it, or a while
    //since it failed: the lookup blocks the game
    if (time(NULL) - last_dns_lookup > (otdm_api_ip[0] ? 86400 : OTDM_RESOLVE_RETRY)) {
        time(&last_dns_lookup);
        gi.cprintf(NULL, PRINT_HIGH, "Resolving API server %s -> ",
                g_http_domain->string);
        struct hostent *h;
        h = gethostbyname(g_http_domain->string);

        if (!h) {
            otdm_api_ip[0] = '\0';
            gi.dprintf(
                    "WARNING: Could not resolve OpenTDM web API server '%s'. HTTP functions unavailable.\n",
                    g_http_domain->string);
            return;
        }

        Q_strncpy(otdm_api_ip, inet_ntoa(*(struct in_addr* )h->h_addr_list[0]),
                sizeof(otdm_api_ip) - 1);
        gi.cprintf(NULL, PRINT_HIGH, "%s\n", otdm_api_ip);
    }
}

/**
 * Resolve the hostname of an http(s) URL once and build a CURLOPT_RESOLVE
 * list for it, so later requests never block the game on DNS.
 * Returns the new list (or NULL on failure). Uses blocking DNS, so only
 * call it at init / level load time.
 */
static struct curl_slist *HTTP_PreResolveURL(const char *url, const char *what) {
    char url_copy[512];
    char entry[300];
    char *host_start, *host_end, *port_str;
    char hostname[256];
    char resolved_ip[16];
    int port = 443;  // default HTTPS
    struct hostent *h;

    Q_strncpy(url_copy, url, sizeof(url_copy) - 1);

    // Parse hostname from URL (http://host:port/path or https://host/path)
    host_start = strstr(url_copy, "://");
    if (!host_start) {
        gi.dprintf("WARNING: %s URL '%s' is missing a scheme.\n", what, url);
        return NULL;
    }
    host_start += 3;

    if (strncmp(url, "http://", 7) == 0) {
        port = 80;
    }

    host_end = strchr(host_start, '/');
    if (host_end) {
        *host_end = '\0';
    }

    port_str = strchr(host_start, ':');
    if (port_str) {
        *port_str = '\0';
        port = atoi(port_str + 1);
    }

    Q_strncpy(hostname, host_start, sizeof(hostname) - 1);

    // literal IPv4 address, nothing to resolve
    if (inet_addr(hostname) != INADDR_NONE) {
        return NULL;
    }

    gi.cprintf(NULL, PRINT_HIGH, "Resolving %s server %s -> ", what, hostname);

    h = gethostbyname(hostname);
    if (!h) {
        gi.dprintf("FAILED\n");
        gi.dprintf("WARNING: Could not resolve %s server '%s'.\n", what, hostname);
        return NULL;
    }

    Q_strncpy(resolved_ip, inet_ntoa(*(struct in_addr*)h->h_addr_list[0]), sizeof(resolved_ip) - 1);
    gi.cprintf(NULL, PRINT_HIGH, "%s\n", resolved_ip);

    // CURLOPT_RESOLVE format: "hostname:port:ip"
    Com_sprintf(entry, sizeof(entry), "%s:%d:%s", hostname, port, resolved_ip);

    if (g_http_debug->value) {
        gi.dprintf("%s DNS pre-resolved: %s\n", what, entry);
    }

    return curl_slist_append(NULL, entry);
}

/**
 * Resolve the host in g_stats_url and cache it. The bundled libcurl has no
 * asynchronous resolver, so letting curl look it up would block the server
 * frame. Called on game state reset and again before posting, it only does
 * a lookup when the URL changed or the cached result is a day old.
 */
void HTTP_ResolveStatsServer(void) {
    CURLU *u;
    char *host, *port;
    struct hostent *h;

    if (!g_send_stats->value || !g_stats_url->string[0]) {
        return;
    }

    if (!strcmp(stats_resolve_url, g_stats_url->string)
            && time(NULL) - stats_last_dns_lookup <= 86400) {
        return;
    }

    Q_strncpy(stats_resolve_url, g_stats_url->string,
            sizeof(stats_resolve_url) - 1);
    stats_resolve_entry[0] = '\0';
    stats_last_dns_lookup = 0;

    u = curl_url();
    if (!u) {
        return;
    }

    host = port = NULL;
    if (curl_url_set(u, CURLUPART_URL, g_stats_url->string, 0) != CURLUE_OK
            || curl_url_get(u, CURLUPART_HOST, &host, 0) != CURLUE_OK
            || curl_url_get(u, CURLUPART_PORT, &port, CURLU_DEFAULT_PORT)
                    != CURLUE_OK) {
        gi.dprintf("WARNING: g_stats_url '%s' is not a valid URL.\n",
                g_stats_url->string);
        goto done;
    }

    // IP literals need no lookup (IPv6 hosts come back bracketed)
    if (strchr(host, ':') || inet_addr(host) != INADDR_NONE) {
        goto done;
    }

    gi.cprintf(NULL, PRINT_HIGH, "Resolving stats server %s -> ", host);
    h = gethostbyname(host);
    if (!h) {
        // leave the cache empty, curl will try again itself when posting
        gi.dprintf("WARNING: Could not resolve stats server '%s'.\n", host);
        goto done;
    }

    Com_sprintf(stats_resolve_entry, sizeof(stats_resolve_entry), "%s:%s:%s",
            host, port, inet_ntoa(*(struct in_addr*) h->h_addr_list[0]));
    time(&stats_last_dns_lookup);
    gi.cprintf(NULL, PRINT_HIGH, "%s\n",
            inet_ntoa(*(struct in_addr*) h->h_addr_list[0]));

done:
    curl_free(host);
    curl_free(port);
    curl_url_cleanup(u);
}

/**
 * Prepare a slot's curl handle for a new request. Handles are reused between
 * downloads and posts, so start from a clean set of options each time.
 */
static void HTTP_SetupHandle(dlhandle_t *dl) {
    dl->tempBuffer = NULL;
    dl->speed = 0;
    dl->fileSize = 0;
    dl->position = 0;

    if (!dl->curl) {
        dl->curl = curl_easy_init();
    } else {
        curl_easy_reset(dl->curl);
    }

    if (g_http_debug->value) {
        curl_easy_setopt(dl->curl, CURLOPT_DEBUGFUNCTION, CURL_Debug);
        curl_easy_setopt(dl->curl, CURLOPT_VERBOSE, 1);
    }

    if (g_http_bind->string[0]) {
        curl_easy_setopt(dl->curl, CURLOPT_INTERFACE, g_http_bind->string);
    }

    if (g_http_proxy->string[0]) {
        curl_easy_setopt(dl->curl, CURLOPT_PROXY, g_http_proxy->string);
    }

    curl_easy_setopt(dl->curl, CURLOPT_NOPROGRESS, 1);
    curl_easy_setopt(dl->curl, CURLOPT_WRITEDATA, dl);
    curl_easy_setopt(dl->curl, CURLOPT_WRITEFUNCTION, HTTP_Recv);
    curl_easy_setopt(dl->curl, CURLOPT_USERAGENT,
            "OpenTDM (" OPENTDM_VERSION ")");
}

/**
 * Actually starts a download by adding it to the curl multihandle. Returns
 * false if it couldn't be started, the slot is released in that case.
 */
static qboolean HTTP_StartDownload(dlhandle_t *dl) {
    cvar_t *hostname;
    char escapedFilePath[1024 * 3];

    hostname = gi.cvar("hostname", NULL, 0);
    if (!hostname) {
        TDM_Error("HTTP_StartDownload: Couldn't get hostname cvar");
    }

    HTTP_SetupHandle(dl);

    HTTP_EscapePath(dl->filePath, escapedFilePath);

    Com_sprintf(dl->URL, sizeof(dl->URL), "http://%s%s%s", otdm_api_ip,
            g_http_path->string, escapedFilePath);

    curl_easy_setopt(dl->curl, CURLOPT_HTTPHEADER, http_header_slist);
    curl_easy_setopt(dl->curl, CURLOPT_ENCODING, "");
    curl_easy_setopt(dl->curl, CURLOPT_FOLLOWLOCATION, 1);
    curl_easy_setopt(dl->curl, CURLOPT_MAXREDIRS, 5);
    curl_easy_setopt(dl->curl, CURLOPT_REFERER, hostname->string);
    curl_easy_setopt(dl->curl, CURLOPT_URL, dl->URL);

    if (curl_multi_add_handle(multi, dl->curl) != CURLM_OK) {
        gi.dprintf("HTTP_StartDownload: curl_multi_add_handle: error\n");
        dl->inuse = false;
        return false;
    }

    handleCount++;
    return true;
}

/**
 * Init libcurl
 */
void HTTP_Init(void) {
    curl_global_init(CURL_GLOBAL_NOTHING);
    multi = curl_multi_init();

    Com_sprintf(hostHeader, sizeof(hostHeader), "Host: %s",
            g_http_domain->string);
    http_header_slist = curl_slist_append(http_header_slist, hostHeader);


    gi.dprintf("%s initialized.\n", curl_version());
}

/**
 * The game is shutting down: drop what is still in flight and close the
 * connections, the server may load the game again (killserver, map).
 */
void HTTP_Shutdown(void) {
    int i;

    for (i = 0; i < MAX_DOWNLOADS; i++) {
        if (downloads[i].curl) {
            curl_multi_remove_handle(multi, downloads[i].curl);
            curl_easy_cleanup(downloads[i].curl);
        }
        // a stats post (HTTP_PostJSON) owns these until it finishes
        free(downloads[i].postData);
        curl_slist_free_all(downloads[i].postHeaders);
        curl_slist_free_all(downloads[i].postResolve);
    }
    memset(downloads, 0, sizeof(downloads));

    for (i = 0; i < MAX_API_REQUESTS; i++) {
        if (api_requests[i].inuse) {
            curl_multi_remove_handle(multi, api_requests[i].curl);
            curl_easy_cleanup(api_requests[i].curl);
            curl_slist_free_all(api_requests[i].headers);
            free(api_requests[i].payload);
        }
    }
    memset(api_requests, 0, sizeof(api_requests));

    if (file_upload.inuse) {
        curl_multi_remove_handle(multi, file_upload.curl);
        curl_easy_cleanup(file_upload.curl);
        curl_slist_free_all(file_upload.headers);
        fclose(file_upload.fp);
    }
    memset(&file_upload, 0, sizeof(file_upload));
    handleCount = 0;

    if (multi) {
        curl_multi_cleanup(multi);
        multi = NULL;
    }
    curl_slist_free_all(http_header_slist);
    http_header_slist = NULL;
    if (mh_resolve_list) {
        curl_slist_free_all(mh_resolve_list);
        mh_resolve_list = NULL;
    }
    curl_slist_free_all(mh_resolve_old);
    mh_resolve_old = NULL;
    mh_resolved_url[0] = '\0';
    curl_global_cleanup();
}

/** remember whether the MegaHealth API could be reached */
static void HTTP_NoteMHResult(const char *url, CURLcode result) {
    if (mh_resolved_url[0] && !strncmp(url, mh_resolved_url, strlen(mh_resolved_url))) {
        mh_unreachable = result != CURLE_OK;
    }
}

/**
 * Handle completion of an API request: hand the response to the callback.
 * The initiator is passed as NULL if the player left (or someone else took
 * the slot) while the request was in flight.
 */
static void HTTP_FinishApiRequest(apirequest_t *req, CURLcode result) {
    long responseCode = 0;
    edict_t *ent;

    HTTP_NoteMHResult(req->url, result);
    if (result == CURLE_OK) {
        curl_easy_getinfo(req->curl, CURLINFO_RESPONSE_CODE, &responseCode);
        if (g_http_debug->value) {
            gi.dprintf("HTTP API: %s - Response: %ld (%u bytes)\n", req->url,
                    responseCode, (unsigned)req->response_len);
        }
    } else {
        gi.dprintf("HTTP API Error: %s - %s\n", req->url,
                curl_easy_strerror(result));
        responseCode = 0;
    }

    if (req->overflow) {
        gi.dprintf("HTTP API: response from %s too large, discarded.\n",
                req->url);
        responseCode = 0;
    }

    curl_multi_remove_handle(multi, req->curl);
    curl_easy_cleanup(req->curl);
    req->curl = NULL;

    if (req->headers) {
        curl_slist_free_all(req->headers);
        req->headers = NULL;
    }

    ent = req->initiator;
    if (ent) {
        if (!ent->inuse || !ent->client
                || ent->client->pers.uniqueid != req->uniqueid) {
            ent = NULL;
        }
    }

    req->response[req->response_len] = '\0';
    free(req->payload);
    req->payload = NULL;

    // the slot stays reserved during the callback so the response buffer
    // can't be reused by a follow-up request queued from inside it
    if (req->callback) {
        req->callback(ent, (int)responseCode,
                responseCode ? req->response : NULL,
                responseCode ? req->response_len : 0, req->ctx);
    }

    req->inuse = false;
}

/**
 * A file upload finished: close the file and report the status.
 */
static void HTTP_FinishUpload(uploadhandle_t *up, CURLcode result) {
    long responseCode = 0;
    http_upload_cb_t done = up->done;

    HTTP_NoteMHResult(up->url, result);
    if (result == CURLE_OK) {
        curl_easy_getinfo(up->curl, CURLINFO_RESPONSE_CODE, &responseCode);
        if (g_http_debug->value) {
            gi.dprintf("HTTP upload: %s - Response: %ld\n", up->url, responseCode);
        }
    } else {
        gi.dprintf("HTTP upload error: %s - %s\n", up->url, curl_easy_strerror(result));
    }

    curl_multi_remove_handle(multi, up->curl);
    curl_easy_cleanup(up->curl);
    up->curl = NULL;
    if (up->headers) {
        curl_slist_free_all(up->headers);
        up->headers = NULL;
    }
    if (up->fp) {
        fclose(up->fp);
        up->fp = NULL;
    }
    up->inuse = false;

    if (done) {
        done((int)responseCode);
    }
}

/**
 * Release everything a post request holds and free its slot.
 */
static void HTTP_ReleasePost(dlhandle_t *dl) {
    free(dl->postData);
    dl->postData = NULL;
    curl_slist_free_all(dl->postHeaders);
    dl->postHeaders = NULL;
    curl_slist_free_all(dl->postResolve);
    dl->postResolve = NULL;

    if (dl->tempBuffer) {
        gi.TagFree(dl->tempBuffer);
        dl->tempBuffer = NULL;
    }

    dl->inuse = false;
}

/**
 * A post request finished. Nobody waits on the result, just log it.
 */
static void HTTP_FinishPost(dlhandle_t *dl, CURLcode result) {
    long responseCode;

    if (result != CURLE_OK) {
        gi.dprintf("HTTP Error: POST %s: %s\n", dl->URL,
                curl_easy_strerror(result));
    } else {
        curl_easy_getinfo(dl->curl, CURLINFO_RESPONSE_CODE, &responseCode);
        if (responseCode >= 200 && responseCode < 300) {
            gi.dprintf("HTTP: POST %s: %ld\n", dl->URL, responseCode);
        } else {
            gi.dprintf("HTTP Error: POST %s: server returned %ld\n", dl->URL,
                    responseCode);
        }
    }

    curl_multi_remove_handle(multi, dl->curl);
    HTTP_ReleasePost(dl);
}

/**
 * Asynchronously POST a JSON document to url, sending token (if not empty) as
 * a bearer token. Takes ownership of json (which must be malloc'd) and frees
 * it in all cases. Returns false if the request couldn't be started.
 */
qboolean HTTP_PostJSON(const char *url, const char *token, char *json,
        size_t len) {
    unsigned i;
    dlhandle_t *dl;
    char auth[MAX_STRING_CHARS];

    for (i = 0; i < MAX_DOWNLOADS; i++) {
        if (!downloads[i].inuse) {
            break;
        }
    }

    if (i == MAX_DOWNLOADS) {
        gi.dprintf("HTTP_PostJSON: no free request slots, not sending to %s\n",
                url);
        free(json);
        return false;
    }

    dl = &downloads[i];
    HTTP_SetupHandle(dl);

    dl->inuse = true;
    dl->tdm_handle = NULL;
    dl->postData = json;
    Q_strncpy(dl->URL, url, sizeof(dl->URL) - 1);

    // use the pre-resolved address so curl doesn't block on DNS
    HTTP_ResolveStatsServer();
    if (stats_resolve_entry[0] && !strcmp(stats_resolve_url, url)) {
        dl->postResolve = curl_slist_append(NULL, stats_resolve_entry);
        curl_easy_setopt(dl->curl, CURLOPT_RESOLVE, dl->postResolve);
    }

    dl->postHeaders = curl_slist_append(NULL,
            "Content-Type: application/json");
    if (token && token[0]) {
        Com_sprintf(auth, sizeof(auth), "Authorization: Bearer %s", token);
        dl->postHeaders = curl_slist_append(dl->postHeaders, auth);
    }
    curl_easy_setopt(dl->curl, CURLOPT_HTTPHEADER, dl->postHeaders);

    curl_easy_setopt(dl->curl, CURLOPT_URL, dl->URL);
    curl_easy_setopt(dl->curl, CURLOPT_POST, 1L);
    curl_easy_setopt(dl->curl, CURLOPT_POSTFIELDS, dl->postData);
    curl_easy_setopt(dl->curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t) len);

    // don't verify https certificates, the static libcurl's CA path may not
    // exist on the server
    curl_easy_setopt(dl->curl, CURLOPT_SSL_VERIFYPEER, 0L);
    curl_easy_setopt(dl->curl, CURLOPT_SSL_VERIFYHOST, 0L);

    // don't let a dead stats server hold a slot forever
    curl_easy_setopt(dl->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(dl->curl, CURLOPT_CONNECTTIMEOUT, 10L);
    curl_easy_setopt(dl->curl, CURLOPT_TIMEOUT, 30L);

    if (curl_multi_add_handle(multi, dl->curl) != CURLM_OK) {
        gi.dprintf("HTTP_PostJSON: curl_multi_add_handle: error\n");
        HTTP_ReleasePost(dl);
        return false;
    }

    handleCount++;
    return true;
}

/**
 * A download finished, find out what it was, whether there were any errors and
 * if so, how severe. If none, rename file and other such stuff.
 */
static void HTTP_FinishDownload(void) {
    int msgs_in_queue;
    CURLMsg *msg;
    CURLcode result;
    dlhandle_t *dl;
    CURL *curl;
    long responseCode;
    double timeTaken;
    curl_off_t fileSize;
    unsigned i;
    qboolean found_post;

    do {
        msg = curl_multi_info_read(multi, &msgs_in_queue);

        if (!msg) {
            gi.dprintf("HTTP_FinishDownload: Odd, no message for us...\n");
            return;
        }

        if (msg->msg != CURLMSG_DONE) {
            gi.dprintf("HTTP_FinishDownload: Got some weird message...\n");
            continue;
        }

        curl = msg->easy_handle;

        // an API request?
        found_post = false;
        for (i = 0; i < MAX_API_REQUESTS; i++) {
            if (api_requests[i].inuse && api_requests[i].curl == curl) {
                HTTP_FinishApiRequest(&api_requests[i], msg->data.result);
                found_post = true;
                break;
            }
        }
        if (found_post) {
            continue;
        }

        if (file_upload.inuse && file_upload.curl == curl) {
            HTTP_FinishUpload(&file_upload, msg->data.result);
            continue;
        }

        // Check downloads
        for (i = 0; i < MAX_DOWNLOADS; i++) {
            if (downloads[i].curl == curl)
                break;
        }

        if (i == MAX_DOWNLOADS) {
            gi.dprintf("HTTP_FinishDownload: Handle not found, ignoring.\n");
            curl_multi_remove_handle(multi, curl);
            continue;
        }

        dl = &downloads[i];

        result = msg->data.result;

        if (dl->postData) {
            HTTP_FinishPost(dl, result);
            continue;
        }

        switch (result) {
        //for some reason curl returns CURLE_OK for a 404...
        case CURLE_HTTP_RETURNED_ERROR:
        case CURLE_OK:

            curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &responseCode);
            if (responseCode == 404) {
                TDM_HandleDownload(dl->tdm_handle, NULL, 0, responseCode);
                gi.dprintf("HTTP: %s: 404 File Not Found\n", dl->URL);
                curl_multi_remove_handle(multi, dl->curl);
                dl->inuse = false;
                continue;
            } else if (responseCode == 200) {
                TDM_HandleDownload(dl->tdm_handle, dl->tempBuffer, dl->position,
                        responseCode);
                // an empty response never allocates a buffer
                if (dl->tempBuffer) {
                    gi.TagFree(dl->tempBuffer);
                }
            } else {
                TDM_HandleDownload(dl->tdm_handle, NULL, 0, responseCode);
                if (dl->tempBuffer) {
                    gi.TagFree(dl->tempBuffer);
                }
            }
            break;

            //fatal error
        default:
            TDM_HandleDownload(dl->tdm_handle, NULL, 0, 0);
            gi.dprintf("HTTP Error: %s: %s\n", dl->URL,
                    curl_easy_strerror(result));
            curl_multi_remove_handle(multi, dl->curl);
            dl->inuse = false;
            continue;
        }

        //show some stats
        curl_easy_getinfo(curl, CURLINFO_TOTAL_TIME, &timeTaken);
        curl_easy_getinfo(curl, CURLINFO_SIZE_DOWNLOAD_T, &fileSize);

        //FIXME:
        //technically i shouldn't need to do this as curl will auto reuse the
        //existing handle when you change the URL. however, the handleCount goes
        //all weird when reusing a download slot in this way. if you can figure
        //out why, please let me know.
        curl_multi_remove_handle(multi, dl->curl);

        dl->inuse = false;

        gi.dprintf("HTTP: Finished %s: %.f bytes, %.2fkB/sec\n", dl->URL,
                (double) fileSize, ((double) fileSize / 1024.0) / timeTaken);
    } while (msgs_in_queue > 0);
}

/**
 *
 */
qboolean HTTP_QueueDownload(tdm_download_t *d) {
    unsigned i;

    // note: handleCount also includes POST/API requests, so the free slot
    // check below is what limits concurrent downloads.

    if (!g_http_enabled->value) {
        if (d->type == DL_CONFIG) {
            gi.cprintf(d->initiator, PRINT_HIGH,
                    "HTTP functions are disabled on this server.\n");
        }
        return false;
    }

    if (!otdm_api_ip[0]) {
        if (d->type == DL_CONFIG) {
            gi.cprintf(d->initiator, PRINT_HIGH,
                    "This server failed to resolve the OpenTDM web API server.\n");
        }
        return false;
    }

    for (i = 0; i < MAX_DOWNLOADS; i++) {
        if (!downloads[i].inuse) {
            break;
        }
    }

    if (i == MAX_DOWNLOADS) {
        if (d->type == DL_CONFIG) {
            gi.cprintf(d->initiator, PRINT_HIGH,
                    "The server is too busy to download configs right now.\n");
        }
        return false;
    }

    downloads[i].tdm_handle = d;
    downloads[i].inuse = true;
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-truncation"
    Q_strncpy(downloads[i].filePath, d->path,
            sizeof(downloads[i].filePath) - 1);
#pragma GCC diagnostic pop
    return HTTP_StartDownload(&downloads[i]);
}

/**
 *
 */
void HTTP_RunDownloads(void) {
    int newHandleCount;
    CURLMcode ret;

    if (!handleCount) {
        return;
    }

    do {
        ret = curl_multi_perform(multi, &newHandleCount);
        if (newHandleCount < (int)handleCount) {
            unsigned before = handleCount;

            HTTP_FinishDownload();
            // completion callbacks may start new requests (e.g. a name check
            // answer starting an identify link): keep those in the count
            handleCount = newHandleCount + (handleCount - before);
        }
    } while (ret == CURLM_CALL_MULTI_PERFORM);

    if (ret != CURLM_OK) {
        gi.dprintf("HTTP_RunDownloads: curl_multi_perform error.\n");
    }
}

/**
 * Discard callback - we don't care about response body for POST requests
 */
static size_t HTTP_DiscardResponse(void *ptr, size_t size, size_t nmemb, void *data) {
    (void)ptr;
    (void)data;
    return size * nmemb;
}

/**
 * Collect an API response body into the request's fixed buffer.
 */
static size_t HTTP_ApiRecv(void *ptr, size_t size, size_t nmemb, void *data) {
    apirequest_t *req = (apirequest_t *)data;
    size_t bytes = size * nmemb;

    if (req->response_len + bytes >= sizeof(req->response)) {
        req->overflow = true;
        return bytes;   // keep reading, but drop it
    }

    memcpy(req->response + req->response_len, ptr, bytes);
    req->response_len += bytes;
    return bytes;
}

/**
 * Pre-resolve the MegaHealth API host. Safe to call often: it only does
 * (blocking) DNS when the URL changed, once a day, and every few minutes while
 * the site can't be reached.
 */
void HTTP_ResolveMHServer(const char *url) {
    struct curl_slist *list;
    qboolean same;

    if (!g_http_enabled->value || !url || !url[0]) {
        return;
    }

    same = !strcmp(url, mh_resolved_url);
    if (same && time(NULL) - mh_resolved_at
            < (mh_unreachable ? MH_RESOLVE_RETRY : MH_RESOLVE_EVERY)) {
        return;
    }

    list = HTTP_PreResolveURL(url, "MegaHealth API");
    time(&mh_resolved_at);
    mh_unreachable = !list;
    if (same && !list) {
        return;     // the old address is better than none
    }
    curl_slist_free_all(mh_resolve_old);
    mh_resolve_old = mh_resolve_list;
    mh_resolve_list = list;
    Q_strncpy(mh_resolved_url, url, sizeof(mh_resolved_url) - 1);
}

static size_t HTTP_ReadUpload(char *buf, size_t size, size_t nmemb, void *data) {
    return fread(buf, size, nmemb, (FILE *)data);
}

/**
 * Tell libcurl where this system keeps its CA certificates (Debian, Fedora,
 * openSUSE): the built in path isn't right everywhere.
 */
static void HTTP_SetCA(CURL *curl) {
#ifndef _WIN32
    static const char *const files[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem"
    };
    size_t i;

    for (i = 0; i < sizeof(files) / sizeof(files[0]); i++) {
        if (access(files[i], R_OK) == 0) {
            curl_easy_setopt(curl, CURLOPT_CAINFO, files[i]);
            return;
        }
    }
#else
    (void)curl;
#endif
}

/**
 * Upload a file as the raw body of a POST (see g_tdm_curl.h).
 */
qboolean HTTP_UploadFile(const char *url, const char *bearer, const char *path,
        long max_kbps, http_upload_cb_t done) {
    uploadhandle_t *up = &file_upload;
    char auth[300];
    long size;

    if (!g_http_enabled->value || up->inuse || !multi) {
        return false;
    }

    up->fp = fopen(path, "rb");
    if (!up->fp) {
        return false;
    }
    fseek(up->fp, 0, SEEK_END);
    size = ftell(up->fp);
    fseek(up->fp, 0, SEEK_SET);

    up->curl = curl_easy_init();
    if (!up->curl) {
        fclose(up->fp);
        up->fp = NULL;
        return false;
    }

    Q_strncpy(up->url, url, sizeof(up->url) - 1);
    up->done = done;
    up->headers = curl_slist_append(NULL, "Content-Type: application/octet-stream");
    // no "100-continue" round trip before the body
    up->headers = curl_slist_append(up->headers, "Expect:");
    if (bearer && bearer[0]) {
        Com_sprintf(auth, sizeof(auth), "Authorization: Bearer %s", bearer);
        up->headers = curl_slist_append(up->headers, auth);
    }

    curl_easy_setopt(up->curl, CURLOPT_URL, up->url);
    curl_easy_setopt(up->curl, CURLOPT_POST, 1L);
    curl_easy_setopt(up->curl, CURLOPT_READFUNCTION, HTTP_ReadUpload);
    curl_easy_setopt(up->curl, CURLOPT_READDATA, up->fp);
    curl_easy_setopt(up->curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)size);
    curl_easy_setopt(up->curl, CURLOPT_HTTPHEADER, up->headers);
    curl_easy_setopt(up->curl, CURLOPT_WRITEFUNCTION, HTTP_DiscardResponse);
    curl_easy_setopt(up->curl, CURLOPT_CONNECTTIMEOUT, 10L);
    // give up only if it stalls: below 512 B/s for a minute
    curl_easy_setopt(up->curl, CURLOPT_LOW_SPEED_LIMIT, 512L);
    curl_easy_setopt(up->curl, CURLOPT_LOW_SPEED_TIME, 60L);
    if (max_kbps > 0) {
        curl_easy_setopt(up->curl, CURLOPT_MAX_SEND_SPEED_LARGE,
                (curl_off_t)max_kbps * 1024);
    }
    curl_easy_setopt(up->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(up->curl, CURLOPT_USERAGENT, "OpenTDM (" OPENTDM_VERSION ")");

    if (g_http_proxy->string[0]) {
        curl_easy_setopt(up->curl, CURLOPT_PROXY, g_http_proxy->string);
    } else {
        curl_easy_setopt(up->curl, CURLOPT_PROXY, "");
        curl_easy_setopt(up->curl, CURLOPT_NOPROXY, "*");
    }
    if (g_http_bind->string[0]) {
        curl_easy_setopt(up->curl, CURLOPT_INTERFACE, g_http_bind->string);
    }

    curl_easy_setopt(up->curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(up->curl, CURLOPT_SSL_VERIFYHOST, 2L);
    // the MegaHealth API host was resolved at map load: never block on DNS
    if (mh_resolve_list && mh_resolved_url[0]
            && !strncmp(url, mh_resolved_url, strlen(mh_resolved_url))) {
        curl_easy_setopt(up->curl, CURLOPT_RESOLVE, mh_resolve_list);
    }
    HTTP_SetCA(up->curl);
    curl_easy_setopt(up->curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(up->curl, CURLOPT_FOLLOWLOCATION, 0L);
    if (g_http_debug->value) {
        curl_easy_setopt(up->curl, CURLOPT_DEBUGFUNCTION, CURL_Debug);
        curl_easy_setopt(up->curl, CURLOPT_VERBOSE, 1L);
    }

    if (curl_multi_add_handle(multi, up->curl) != CURLM_OK) {
        curl_easy_cleanup(up->curl);
        up->curl = NULL;
        curl_slist_free_all(up->headers);
        up->headers = NULL;
        fclose(up->fp);
        up->fp = NULL;
        return false;
    }

    up->inuse = true;
    handleCount++;
    return true;
}

/**
 * Asynchronously POST a JSON body to <base_url><path> and call cb with the
 * response once it completes (on a later server frame).
 *
 * cb receives http_code 0 on transport errors (DNS, timeout, refused...).
 * Returns false if the request could not be queued (cb is not called).
 */
qboolean HTTP_ApiPost(const char *base_url, const char *path,
        const char *bearer, const char *json, edict_t *initiator,
        http_api_cb_t cb, int ctx) {
    apirequest_t *req = NULL;
    unsigned i;
    char auth[300];

    if (!g_http_enabled->value || !base_url || !base_url[0]) {
        return false;
    }

    if (strlen(json) >= MAX_API_PAYLOAD) {
        gi.dprintf("HTTP_ApiPost: payload too large for %s\n", path);
        return false;
    }

    for (i = 0; i < MAX_API_REQUESTS; i++) {
        if (!api_requests[i].inuse) {
            req = &api_requests[i];
            break;
        }
    }

    if (!req) {
        gi.dprintf("HTTP_ApiPost: no free request slots for %s\n", path);
        return false;
    }

    memset(req, 0, sizeof(*req));
    req->payload = malloc(strlen(json) + 1);
    if (!req->payload) {
        return false;
    }
    strcpy(req->payload, json);
    Com_sprintf(req->url, sizeof(req->url), "%s%s", base_url, path);
    req->initiator = initiator;
    req->uniqueid = (initiator && initiator->client)
            ? initiator->client->pers.uniqueid : 0;
    req->callback = cb;
    req->ctx = ctx;

    req->curl = curl_easy_init();
    if (!req->curl) {
        gi.dprintf("HTTP_ApiPost: curl_easy_init failed.\n");
        free(req->payload);
        req->payload = NULL;
        return false;
    }

    req->headers = curl_slist_append(NULL, "Content-Type: application/json");
    req->headers = curl_slist_append(req->headers, "Accept: application/json");
    if (bearer && bearer[0]) {
        Com_sprintf(auth, sizeof(auth), "Authorization: Bearer %s", bearer);
        req->headers = curl_slist_append(req->headers, auth);
    }

    curl_easy_setopt(req->curl, CURLOPT_URL, req->url);
    curl_easy_setopt(req->curl, CURLOPT_POST, 1L);
    curl_easy_setopt(req->curl, CURLOPT_POSTFIELDS, req->payload);
    curl_easy_setopt(req->curl, CURLOPT_HTTPHEADER, req->headers);
    curl_easy_setopt(req->curl, CURLOPT_TIMEOUT, 8L);
    curl_easy_setopt(req->curl, CURLOPT_CONNECTTIMEOUT, 4L);
    curl_easy_setopt(req->curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(req->curl, CURLOPT_USERAGENT, "OpenTDM-MegaHealth (" OPENTDM_VERSION ")");
    curl_easy_setopt(req->curl, CURLOPT_WRITEFUNCTION, HTTP_ApiRecv);
    curl_easy_setopt(req->curl, CURLOPT_WRITEDATA, req);

    if (g_http_proxy->string[0]) {
        curl_easy_setopt(req->curl, CURLOPT_PROXY, g_http_proxy->string);
    } else {
        curl_easy_setopt(req->curl, CURLOPT_PROXY, "");
        curl_easy_setopt(req->curl, CURLOPT_NOPROXY, "*");
    }

    if (g_http_bind->string[0]) {
        curl_easy_setopt(req->curl, CURLOPT_INTERFACE, g_http_bind->string);
    }

    curl_easy_setopt(req->curl, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(req->curl, CURLOPT_SSL_VERIFYHOST, 2L);

    if (mh_resolve_list && !strcmp(base_url, mh_resolved_url)) {
        curl_easy_setopt(req->curl, CURLOPT_RESOLVE, mh_resolve_list);
    }

    HTTP_SetCA(req->curl);

    curl_easy_setopt(req->curl, CURLOPT_HTTP_VERSION, CURL_HTTP_VERSION_1_1);
    curl_easy_setopt(req->curl, CURLOPT_FOLLOWLOCATION, 0L);

    if (g_http_debug->value) {
        curl_easy_setopt(req->curl, CURLOPT_DEBUGFUNCTION, CURL_Debug);
        curl_easy_setopt(req->curl, CURLOPT_VERBOSE, 1L);
        gi.dprintf("HTTP_ApiPost: %s %.300s\n", req->url, req->payload);
    }

    if (curl_multi_add_handle(multi, req->curl) != CURLM_OK) {
        gi.dprintf("HTTP_ApiPost: curl_multi_add_handle failed.\n");
        curl_easy_cleanup(req->curl);
        req->curl = NULL;
        curl_slist_free_all(req->headers);
        req->headers = NULL;
        free(req->payload);
        req->payload = NULL;
        return false;
    }

    req->inuse = true;
    handleCount++;
    return true;
}

// Weapon names for JSON output
static const char *weapon_names[] = {
    "invalid", "world", "bl", "sg", "ssg", "mg", "cg",
    "hg", "gl", "rl", "hb", "rg", "bfg"
};

/**
 * Send full match stats to web API at end of match
 */
static qboolean HTTP_BuildMatchStats(matchinfo_t *match, char *payload,
        size_t payload_size)
{
    unsigned i, w;
    cvar_t *hostname;
    char *p;
    size_t remaining;
    int written;
    teamplayer_t *player;
    // a character takes up to 6 bytes escaped (\u00XX)
    char escaped_name[sizeof(player->name) * 6];
    char escaped_identity[sizeof(player->identity) * 6];
    char escaped_host[1024];
    char escaped_map[sizeof(match->mapname) * 6];
    char escaped_demo[sizeof(game.mvd.filename) * 6];
    int total_damage_dealt, total_damage_received;

    if (!match || !match->teamplayers) {
        gi.dprintf("HTTP_PostMatchEndWithStats: No match data available.\n");
        return false;
    }

    hostname = gi.cvar("hostname", "unknown", 0);

    JSON_Escape(escaped_host, sizeof(escaped_host), hostname->string);
    JSON_Escape(escaped_map, sizeof(escaped_map), match->mapname);
    JSON_Escape(escaped_demo, sizeof(escaped_demo), game.mvd.filename);

    p = payload;
    remaining = payload_size;

    // Start JSON - match metadata. How the match ended (status, score,
    // winner) is in the end event around it (MH_MatchEnded), the match id in
    // the batch: not repeated here.
    written = snprintf(p, remaining,
        "{"
        "\"server\":\"%s\","
        "\"map\":\"%s\","
        "\"mode\":%d,"
        "\"timelimit\":%d,"
        "\"demo\":\"%s\","
        "\"lineup\":{\"a\":%d,\"b\":%d},"
        "\"players\":[",
        escaped_host,
        escaped_map,
        match->game_mode,
        match->timelimit,
        escaped_demo,
        match->lineup[TEAM_A],
        match->lineup[TEAM_B]
    );

    if (written < 0 || (size_t)written >= remaining) {
        gi.dprintf("HTTP_PostMatchEndWithStats: Buffer overflow in header.\n");
        return false;
    }
    p += written;
    remaining -= written;

    // Add each player's stats
    for (i = 0; i < match->num_teamplayers; i++) {
        player = &match->teamplayers[i];

        // Calculate total damage
        total_damage_dealt = 0;
        total_damage_received = 0;
        for (w = 0; w < TDMG_MAX; w++) {
            total_damage_dealt += player->damage_dealt[w];
            total_damage_received += player->damage_received[w];
        }

        JSON_Escape(escaped_name, sizeof(escaped_name), player->name);
        JSON_Escape(escaped_identity, sizeof(escaped_identity), player->identity);

        // Player base stats
        written = snprintf(p, remaining,
            "%s{"
            "\"name\":\"%s\","
            "\"identity\":\"%s\","
            "\"team\":\"%s\","
            "\"started\":%s,"
            "\"ping\":%u,"
            "\"finished\":%s,"
            "\"played_secs\":%d,"
            "\"kills\":{\"enemy\":%u,\"team\":%u,\"self\":%u},"
            "\"deaths\":%u,"
            "\"telefrags\":%u,"
            "\"damage\":{\"dealt\":%d,\"received\":%d,\"team_dealt\":%u,\"team_received\":%u},"
            "\"powerups\":{"
                "\"quad\":{\"kills\":%u,\"deaths\":%u,\"dealt\":%u,\"received\":%u},"
                "\"pent\":{\"kills\":%u,\"deaths\":%u,\"dealt\":%u,\"received\":%u}"
            "},"
            "\"weapons\":{",
            i > 0 ? "," : "",
            escaped_name,
            escaped_identity,
            player->team == TEAM_A ? "a" : "b",
            player->started ? "true" : "false",
            player->ping,
            (player->client && player->client->inuse
                    && player->client->client->pers.team == player->team)
                    ? "true" : "false",
            FRAMES_TO_SECS(player->played_frames),
            player->enemy_kills,
            player->team_kills,
            player->suicides,
            player->deaths,
            player->telefrags,
            total_damage_dealt,
            total_damage_received,
            player->team_dealt,
            player->team_recvd,
            player->quad_kills,
            player->quad_deaths,
            player->quad_dealt,
            player->quad_recvd,
            player->pent_kills,
            player->pent_deaths,
            player->pent_dealt,
            player->pent_recvd
        );

        if (written < 0 || (size_t)written >= remaining) {
            gi.dprintf("HTTP_PostMatchEndWithStats: Buffer overflow in player %d.\n", i);
            return false;
        }
        p += written;
        remaining -= written;

        // Add weapon stats (skip INVALID and WORLD)
        for (w = TDMG_BLASTER; w < TDMG_MAX; w++) {
            // Skip weapons with no activity
            if (player->shots_fired[w] == 0 && player->killweapons[w] == 0 &&
                player->deathweapons[w] == 0 && player->damage_dealt[w] == 0) {
                continue;
            }

            written = snprintf(p, remaining,
                "%s\"%s\":{\"shots\":%u,\"hits\":%u,\"kills\":%u,\"deaths\":%u,\"dmg_dealt\":%u,\"dmg_recv\":%u}",
                (p[-1] == '{') ? "" : ",",
                weapon_names[w],
                player->shots_fired[w],
                player->shots_hit[w],
                player->killweapons[w],
                player->deathweapons[w],
                player->damage_dealt[w],
                player->damage_received[w]
            );

            if (written < 0 || (size_t)written >= remaining) {
                gi.dprintf("HTTP_PostMatchEndWithStats: Buffer overflow in weapons.\n");
                return false;
            }
            p += written;
            remaining -= written;
        }

        // Close weapons object, add items object
        // Note: ITEM_ITEM_HEALTH only tracks mega health (regular health not tracked)
        // Armor shards also not tracked per TDM_IsTrackableItem
        written = snprintf(p, remaining,
            "},\"items\":{"
            "\"ra\":%u,\"ya\":%u,\"ga\":%u,"
            "\"mh\":%u,"
            "\"quad\":%u,\"pent\":%u"
            "}}",
            player->items_collected[ITEM_ITEM_ARMOR_BODY],
            player->items_collected[ITEM_ITEM_ARMOR_COMBAT],
            player->items_collected[ITEM_ITEM_ARMOR_JACKET],
            player->items_collected[ITEM_ITEM_HEALTH],
            player->items_collected[ITEM_ITEM_QUAD],
            player->items_collected[ITEM_ITEM_INVULNERABILITY]
        );
        if (written < 0 || (size_t)written >= remaining) {
            return false;
        }
        p += written;
        remaining -= written;
    }

    // Close players array and root object
    written = snprintf(p, remaining, "]}");
    if (written < 0 || (size_t)written >= remaining) {
        gi.dprintf("HTTP_PostMatchEndWithStats: Buffer overflow in footer.\n");
        return false;
    }
    p += written;

    if (g_http_debug->value) {
        gi.dprintf("HTTP_PostMatchEndWithStats: Payload size=%d bytes, %d players\n",
                   (int)(p - payload), match->num_teamplayers);
    }

    return true;
}

/**
 * A match is over (any reason): build the end of match stats and hand them to
 * the MegaHealth live match stream, which sends them with the end event.
 */
void HTTP_PostMatchEndWithStats(matchinfo_t *match, const char *status)
{
    static char payload[MH_STATS_MAX];

    if (!HTTP_BuildMatchStats(match, payload, sizeof(payload))) {
        payload[0] = '\0';
    }
    MH_MatchEnded(match, status, payload[0] ? payload : NULL);
}

/**
 * POST a JSON body and wait for the answer (at most timeout_secs). Only for
 * shutdown, when there is no next frame to finish an async request in.
 * Returns the HTTP status, 0 on transport errors.
 */
int HTTP_ApiPostSync(const char *base_url, const char *path,
        const char *bearer, const char *json, long timeout_secs)
{
    CURL *curl;
    struct curl_slist *headers = NULL;
    char url[512], auth[300];
    long code = 0;

    if (!g_http_enabled->value || !base_url || !base_url[0]) {
        return 0;
    }
    curl = curl_easy_init();
    if (!curl) {
        return 0;
    }
    Com_sprintf(url, sizeof(url), "%s%s", base_url, path);
    headers = curl_slist_append(headers, "Content-Type: application/json");
    if (bearer && bearer[0]) {
        Com_sprintf(auth, sizeof(auth), "Authorization: Bearer %s", bearer);
        headers = curl_slist_append(headers, auth);
    }
    curl_easy_setopt(curl, CURLOPT_URL, url);
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, json);
    curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_secs);
    curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, timeout_secs);
    curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, HTTP_DiscardResponse);
    curl_easy_setopt(curl, CURLOPT_USERAGENT, "OpenTDM-MegaHealth (" OPENTDM_VERSION ")");
    if (g_http_proxy->string[0]) {
        curl_easy_setopt(curl, CURLOPT_PROXY, g_http_proxy->string);
    } else {
        curl_easy_setopt(curl, CURLOPT_PROXY, "");
        curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
    }
    if (g_http_bind->string[0]) {
        curl_easy_setopt(curl, CURLOPT_INTERFACE, g_http_bind->string);
    }
    if (mh_resolve_list && !strcmp(base_url, mh_resolved_url)) {
        curl_easy_setopt(curl, CURLOPT_RESOLVE, mh_resolve_list);
    }
    HTTP_SetCA(curl);
    if (curl_easy_perform(curl) == CURLE_OK) {
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
    }
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return (int)code;
}
#else

/**
 *
 */
void HTTP_RunDownloads(void) {
}

void HTTP_Shutdown(void) {
}

/**
 *
 */
void HTTP_Init(void) {
    gi.dprintf(
            "WARNING: OpenTDM was built without libcurl. Some features will be unavailable.\n");
}

/**
 *
 */
qboolean HTTP_QueueDownload(tdm_download_t *d) {
    if (d->type == DL_CONFIG)
        gi.cprintf(d->initiator, PRINT_HIGH,
                "HTTP functions are not compiled on this server.\n");
    return false;
}

/**
 *
 */
void HTTP_ResolveOTDMServer(void) {
}

/**
 *
 */
void HTTP_ResolveStatsServer(void) {
}

/**
 *
 */
qboolean HTTP_PostJSON(const char *url, const char *token, char *json,
        size_t len) {
    gi.dprintf("Not sending match stats, OpenTDM was built without libcurl.\n");
    free(json);
    return false;
}
void HTTP_PostMatchEndWithStats(matchinfo_t *match, const char *status) {
    MH_MatchEnded(match, status, NULL);
}
int HTTP_ApiPostSync(const char *base_url, const char *path,
        const char *bearer, const char *json, long timeout_secs) {
    (void)base_url; (void)path; (void)bearer; (void)json; (void)timeout_secs;
    return 0;
}
void HTTP_ResolveMHServer(const char *url) {
    (void)url;
}

qboolean HTTP_ApiPost(const char *base_url, const char *path,
        const char *bearer, const char *json, edict_t *initiator,
        http_api_cb_t cb, int ctx) {
    (void)base_url; (void)path; (void)bearer; (void)json;
    (void)initiator; (void)cb; (void)ctx;
    return false;
}
qboolean HTTP_UploadFile(const char *url, const char *bearer, const char *path,
        long max_kbps, http_upload_cb_t done) {
    (void)url; (void)bearer; (void)path; (void)max_kbps; (void)done;
    return false;
}

#endif
