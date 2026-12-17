/**
 * HTTP stuff
 */

void HTTP_Init (void);
void HTTP_Shutdown (void);
qboolean HTTP_QueueDownload (tdm_download_t *d);
void HTTP_ResolveOTDMServer (void);
void HTTP_ResolveStatsServer (void);
qboolean HTTP_PostJSON (const char *url, const char *token, char *json,
        size_t len);
// a match is over: builds the stats and hands them to MH_MatchEnded
void HTTP_PostMatchEndWithStats(matchinfo_t *match, const char *status);
// blocking POST (shutdown only), returns the HTTP status or 0
int HTTP_ApiPostSync(const char *base_url, const char *path,
        const char *bearer, const char *json, long timeout_secs);

/**
 * JSON API requests (MegaHealth). Callback gets initiator NULL if the
 * player left meanwhile, http_code 0 + body NULL on transport errors.
 */
typedef void (*http_api_cb_t)(edict_t *initiator, int http_code,
        const char *body, size_t len, int ctx);
void HTTP_ResolveMHServer(const char *url);

// Upload a file (a match MVD) as the raw body of a POST, one at a time,
// streamed from disk at most max_kbps KiB/s. done() gets the HTTP status
// (0 = network error). Returns false if an upload is already running or it
// could not be started.
typedef void (*http_upload_cb_t)(int http_code);
qboolean HTTP_UploadFile(const char *url, const char *bearer, const char *path,
        long max_kbps, http_upload_cb_t done);
qboolean HTTP_ApiPost(const char *base_url, const char *path,
        const char *bearer, const char *json, edict_t *initiator,
        http_api_cb_t cb, int ctx);
