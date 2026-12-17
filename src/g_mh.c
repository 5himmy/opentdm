/**
 * MegaHealth network integration. See g_mh.h for the overall flow.
 *
 * API (all POST, JSON, "Authorization: Bearer <mh_api_key>"):
 *   <mh_api_url>/player/check     {"name","ip"}
 *       -> {"status":"unregistered"|"registered"|"verified",
 *           "identity"?, "main_nick"?, "nicks"?: [...]}
 *   <mh_api_url>/player/link/start {"name","ip"}
 *       -> {"code":"123456", "token", "expires_in"}
 *   <mh_api_url>/player/link/poll  {"token"}
 *       -> {"status":"pending"|"expired"}
 *        | {"status":"ok", "identity", "identity_expires_in":86400,
 *           "main_nick", "nicks":[...]}
 *   <mh_api_url>/server/call      {"size"}
 *       -> {"status":"sent"|"queued"|"failed"|"off"}
 *        | {"status":"cooldown", "wait":"<seconds>"}
 *
 * "identity" is an opaque token for this connection only: it goes back to the
 * site with the match events / stats, which turns it into the account. The
 * server never learns the account id.
 *
 * Link flow (no typing or pasting in the Q2 console): a registered name gets
 * [FAKE] and a 6 digit code on screen; the player enters that code on the
 * website while signed in, and we poll until it was claimed.
 */
#include <time.h>

#include "g_local.h"
#include "g_tdm.h"
#include "g_mh.h"
#include "g_mh_json.h"

cvar_t *mh_enabled;
cvar_t *mh_api_url;
cvar_t *mh_api_key;
cvar_t *mh_site_url;
cvar_t *mh_chat_verified_only;
cvar_t *mh_teams_verified_only;
cvar_t *mh_rejoin_secs;
cvar_t *mh_rejoin_extra;
cvar_t *mh_demo_upload;
cvar_t *mh_demo_upload_kbps;
cvar_t *mh_demo_keep;
cvar_t *mh_green_names;

static void MH_LoadDemoQueue(void);
static void MH_DemoFrame(void);

// link flow timings, seconds
#define MH_LINK_POLL        3
#define MH_LINK_REMIND      25
#define MH_LINK_RETRY       30      // after a failed start
#define MH_IDENTITY_SPARE   3600    // see MH_StoreIdentity

// name checks, seconds
#define MH_CHECK_RETRY      30      // after a failed one
#define MH_CHECK_AGAIN      3       // "identify" typed after a failed one

static void MH_StartLink(edict_t *ent);
static void MH_ClearLink(edict_t *ent);

/**
 * Register cvars. Called from InitGame.
 */
void MH_InitCvars(void) {
    // master switch for the MegaHealth network features
    mh_enabled = gi.cvar("mh_enabled", "1", 0);

    // base url of the game API, no trailing slash
    // ex: https://megahealth.example/api/game/v1
    mh_api_url = gi.cvar("mh_api_url", "", 0);

    // per-server key from the website (Servers page). Keep this secret.
    mh_api_key = gi.cvar("mh_api_key", "", 0);

    // shown to players so they know where to enter their identify code
    mh_site_url = gi.cvar("mh_site_url", "", 0);

    // only identified MegaHealth players may chat (say, say_team, talk)
    mh_chat_verified_only = gi.cvar("mh_chat_verified_only", "1", 0);

    // only identified MegaHealth players may join a team
    mh_teams_verified_only = gi.cvar("mh_teams_verified_only", "1", 0);

    // an identified player who drops out of a match and is back within this
    // many seconds, from the same address, doesn't have to identify again
    mh_rejoin_secs = gi.cvar("mh_rejoin_secs", "300", 0);

    // 1v1: how much longer the match waits for a player who is back but has to
    // identify first
    mh_rejoin_extra = gi.cvar("mh_rejoin_extra", "120", 0);

    // every match is recorded (MVD) and uploaded to the site
    mh_demo_upload = gi.cvar("mh_demo_upload", "1", 0);

    // upload speed cap in KiB/s so it never hurts pings (0 = no cap)
    mh_demo_upload_kbps = gi.cvar("mh_demo_upload_kbps", "256", 0);

    // keep the local demo file after a successful upload
    mh_demo_keep = gi.cvar("mh_demo_keep", "1", 0);

    // identified players' names are green on the scoreboard and the crosshair
    mh_green_names = gi.cvar("mh_green_names", "1", 0);
}

/**
 * The name in the green half of the Q2 font if the player is identified.
 * Every client draws a character with the high bit set green, and it takes
 * no more room in the scoreboard than the white name. Spaces stay as they
 * are. Returns one of a few static buffers, two names fit in one sprintf.
 */
const char *MH_GreenName(const char *name, qboolean identified) {
    static char buf[4][MH_NICK_LEN * 2];
    static int  n;
    char        *out;
    size_t      i;

    if (!identified || !mh_green_names->value) {
        return name;
    }

    out = buf[n++ & 3];
    for (i = 0; name[i] && i < sizeof(buf[0]) - 1; i++) {
        out[i] = name[i] == ' ' ? ' ' : name[i] | 0x80;
    }
    out[i] = 0;
    return out;
}

qboolean MH_IsIdentified(const gclient_t *cl) {
    return cl->pers.mh_status == MH_VERIFIED;
}

qboolean MH_Active(void) {
    return mh_enabled->value && mh_api_url->string[0] && mh_api_key->string[0];
}

/**
 * Look up the API host ahead of time, so requests never block on DNS
 * mid-game.
 */
void MH_ResolveSite(void) {
    if (MH_Active()) {
        HTTP_ResolveMHServer(mh_api_url->string);
    }
}

/**
 * Called on every level load, after the game state was reset
 * (MH_ResolveSite).
 */
void MH_LevelInit(void) {
    if (!MH_Active()) {
        return;
    }
    MH_LoadOutbox();

    if (mh_demo_upload->value) {
        // every MegaHealth match gets an MVD, uncompressed (.mvd2)
        if ((int)g_record_mvd->value != 1) {
            gi.cvar_forceset("g_record_mvd", "1");
        }
        if (!MVD_CAPABLE) {
            gi.dprintf("MegaHealth: MVD recording is off on this server, "
                    "matches will have no demo. Set sv_mvd_enable 1.\n");
        }
        MH_LoadDemoQueue();
    }
}

/**
 * Lowercase and trim whitespace.
 * Must stay in sync with normalizeNick() in web/src/lib/nick.ts.
 */
void MH_NormalizeName(const char *in, char *out, size_t out_size) {
    size_t j = 0;
    const char *p = in;

    if (!out_size) {
        return;
    }

    // leading whitespace
    while (*p == ' ' || *p == '\t') {
        p++;
    }

    for (; *p && j + 1 < out_size; p++) {
        char c = *p;
        if (c >= 'A' && c <= 'Z') {
            c += 'a' - 'A';
        }
        out[j++] = c;
    }

    // trailing whitespace
    while (j > 0 && (out[j - 1] == ' ' || out[j - 1] == '\t')) {
        j--;
    }
    out[j] = '\0';
}

static const char *MH_ClientIP(edict_t *ent) {
    return IP(&ent->client->pers.address);
}

static const char *MH_SiteHint(void) {
    return mh_site_url->string[0] ? mh_site_url->string : "the MegaHealth website";
}

/**
 * Is this one of the nicks of the (verified) player pers belongs to?
 */
static qboolean MH_HasNick(const client_persistent_t *pers, const char *name) {
    char a[MH_NICK_LEN * 2], b[MH_NICK_LEN * 2];
    int i;

    MH_NormalizeName(name, a, sizeof(a));
    for (i = 0; i < MH_MAX_NICKS; i++) {
        if (!pers->mh_nicks[i][0]) {
            continue;
        }
        MH_NormalizeName(pers->mh_nicks[i], b, sizeof(b));
        if (!strcmp(a, b)) {
            return true;
        }
    }
    return false;
}

static qboolean MH_OwnsNick(edict_t *ent, const char *name) {
    return MH_HasNick(&ent->client->pers, name);
}

static void MH_ClearIdentity(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;

    pers->mh_identity[0] = '\0';
    pers->mh_identity_expires = 0;
    memset(pers->mh_nicks, 0, sizeof(pers->mh_nicks));
}

/**
 * Store identity from a check/identify response.
 */
static void MH_StoreIdentity(edict_t *ent, const char *body) {
    client_persistent_t *pers = &ent->client->pers;
    char main_nick[MH_NICK_LEN];
    int ttl, spare;

    MH_ClearIdentity(ent);
    JSON_GetString(body, "identity", pers->mh_identity, sizeof(pers->mh_identity));

    // a match counts if the token was still good when it started: stop using
    // it a bit earlier, there may be a restart vote or a long countdown
    if (JSON_GetInt(body, "identity_expires_in", &ttl) && ttl > 0) {
        spare = ttl / 10 < MH_IDENTITY_SPARE ? ttl / 10 : MH_IDENTITY_SPARE;
        pers->mh_identity_expires = (unsigned)time(NULL) + (unsigned)(ttl - spare);
    }

    if (JSON_GetStringArray(body, "nicks", &pers->mh_nicks[0][0],
            MH_NICK_LEN, MH_MAX_NICKS) <= 0) {
        // older api / no list: at least remember the main nick
        if (JSON_GetString(body, "main_nick", main_nick, sizeof(main_nick))) {
            Q_strncpy(pers->mh_nicks[0], main_nick, MH_NICK_LEN - 1);
        }
    }
}

/**
 * Mask the player's wanted name as "<name>[FAKE]", keeping it within the
 * 15 char netname limit.
 */
static void MH_ApplyFake(edict_t *ent) {
    char fake[MH_NICK_LEN];
    size_t max_base = sizeof(fake) - 1 - strlen(MH_FAKE_SUFFIX);

    Q_strncpy(fake, ent->client->pers.mh_wanted_name, max_base);
    strcat(fake, MH_FAKE_SUFFIX);

    G_SetNetname(ent, fake);
    gi.dprintf("MegaHealth: %s[%s] uses a registered name, shown as %s\n",
            ent->client->pers.mh_wanted_name, MH_ClientIP(ent), fake);

    MH_StartLink(ent);
}

/**
 * /player/check response.
 */
static void MH_CheckFinished(edict_t *ent, int code, const char *body,
        size_t len, int seq) {
    client_persistent_t *pers;
    char status[32];

    (void)len;

    if (!ent) {
        return;     // player left
    }

    pers = &ent->client->pers;

    // unknown: asked again after a failed check (MH_RetryCheck)
    if (seq != pers->mh_check_seq
            || (pers->mh_status != MH_PENDING && pers->mh_status != MH_UNKNOWN)) {
        return;     // name changed again / identified meanwhile, stale answer
    }

    if (code != 200 || !JSON_GetString(body, "status", status, sizeof(status))) {
        if (pers->mh_status == MH_UNKNOWN) {
            return;     // still no answer, said and done the first time
        }
        if (code == 401 || code == 403) {
            gi.dprintf("MegaHealth: API rejected our key (HTTP %d), check mh_api_key.\n", code);
        } else {
            gi.dprintf("MegaHealth: name check for %s failed (HTTP %d).\n",
                    pers->mh_wanted_name, code);
        }
        pers->mh_status = MH_UNKNOWN;   // fail open
        // nobody can identify now: the join code has to do
        if (!ent->client->pers.team && Info_ValueForKey(pers->userinfo, "joincode")[0]) {
            TDM_RejoinSpectator(ent, strtoul(Info_ValueForKey(pers->userinfo, "joincode"), NULL, 10));
        }
        return;
    }

    if (!strcmp(status, "registered")) {
        pers->mh_status = MH_FAKE;
        MH_ApplyFake(ent);
        MH_CheckTeam(ent);
    } else if (!strcmp(status, "verified")) {
        pers->mh_status = MH_VERIFIED;
        MH_StoreIdentity(ent, body);
        gi.dprintf("MegaHealth: %s[%s] recognised\n",
                pers->mh_wanted_name, MH_ClientIP(ent));
        gi.cprintf(ent, PRINT_HIGH, "MegaHealth: welcome back, you are identified as %s.\n",
                pers->mh_wanted_name);
    } else {
        pers->mh_status = MH_UNREGISTERED;
        MH_CheckTeam(ent);
    }
}

static void MH_SendCheck(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;
    char name[MH_NICK_LEN * 6 + 1];
    char json[512];

    JSON_Escape(name, sizeof(name), pers->mh_wanted_name);
    Com_sprintf(json, sizeof(json), "{\"name\":\"%s\",\"ip\":\"%s\"}",
            name, MH_ClientIP(ent));

    pers->mh_check_sent = (unsigned)time(NULL);
    if (!HTTP_ApiPost(mh_api_url->string, "/player/check", mh_api_key->string,
            json, ent, MH_CheckFinished, pers->mh_check_seq)) {
        pers->mh_status = MH_UNKNOWN;   // fail open
    }
}

/**
 * The name check failed (site down, too busy): ask again every "wait" seconds.
 * The player stays MH_UNKNOWN until there is an answer, so nobody is held back
 * while the site is down. Returns false if it isn't time yet.
 */
static qboolean MH_RetryCheck(edict_t *ent, unsigned now, unsigned wait) {
    client_persistent_t *pers = &ent->client->pers;

    if (pers->mh_status != MH_UNKNOWN || pers->mvdclient || !pers->mh_wanted_name[0]
            || now - pers->mh_check_sent < wait) {
        return false;
    }
    pers->mh_check_seq++;
    MH_SendCheck(ent);
    return true;
}

/**
 * The player's name was set (first join or name change).
 */
void MH_NameChanged(edict_t *ent, const char *name) {
    client_persistent_t *pers = &ent->client->pers;

    Q_strncpy(pers->mh_wanted_name, name, sizeof(pers->mh_wanted_name) - 1);
    pers->mh_check_seq++;
    MH_ClearLink(ent);

    if (!MH_Active() || pers->mvdclient) {
        pers->mh_status = MH_UNKNOWN;
        return;
    }

    // switching between your own registered nicks keeps you verified
    if (pers->mh_status == MH_VERIFIED) {
        if (MH_OwnsNick(ent, name)) {
            return;
        }
        MH_ClearIdentity(ent);
    }

    if (!name[0]) {
        pers->mh_status = MH_UNKNOWN;
        return;
    }

    pers->mh_status = MH_PENDING;
    MH_SendCheck(ent);
}

/**
 * An answer that arrived while the player was loading the map had nobody to go
 * to (HTTP_FinishApiRequest): ask again. If it is still on its way, whichever
 * comes second changes nothing.
 */
void MH_NextLevel(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;

    if (!MH_Active()) {
        return;
    }
    if (pers->mh_status == MH_PENDING) {
        pers->mh_check_seq++;
        MH_SendCheck(ent);
    } else if (pers->mh_status == MH_FAKE && pers->mh_link_busy) {
        if (pers->mh_link_token[0]) {
            pers->mh_link_busy = false;     // MH_RunFrame polls again
        } else {
            MH_StartLink(ent);
        }
    }
}

/**
 * The API confirmed who this player is (identify code or website link).
 */
static void MH_Identified(edict_t *ent, const char *body) {
    client_persistent_t *pers = &ent->client->pers;
    teamplayer_t *tp;

    MH_StoreIdentity(ent, body);
    MH_ClearLink(ent);
    pers->mh_status = MH_VERIFIED;
    pers->mh_check_seq++;   // drop any check still in flight

    // playing the running match without an identity: their stats go to this
    // account. Not what someone who left the team did under another name.
    tp = ent->client->resp.teamplayerinfo;
    if (tp && pers->team == tp->team && !tp->identity[0]) {
        Q_strncpy(tp->identity, pers->mh_identity, sizeof(tp->identity) - 1);
    }

    // keep the name they use if it's theirs, otherwise switch to their main nick
    if (MH_OwnsNick(ent, pers->mh_wanted_name) || !pers->mh_nicks[0][0]) {
        G_SetNetname(ent, pers->mh_wanted_name);
    } else {
        G_SetNetname(ent, pers->mh_nicks[0]);
    }

    gi.bprintf(PRINT_HIGH, "%s is identified on MegaHealth.\n",
            pers->netname);
    gi.dprintf("MegaHealth: %s[%s] identified\n",
            pers->netname, MH_ClientIP(ent));

    // dropped out of the running match before: back to their place
    TDM_RejoinIdentified(ent);
}

qboolean MH_SameAddress(const netadr_t *a, const netadr_t *b) {
    return a->type == b->type
            && !memcmp(a->ip.u8, b->ip.u8, a->type == NA_IP6 ? IP6_LEN : IP4_LEN);
}

qboolean MH_OwnsPlace(edict_t *ent, const teamplayer_t *t) {
    return ent->client->pers.mh_status == MH_VERIFIED
            && t->saved_client->pers.mh_status == MH_VERIFIED
            && MH_OwnsNick(ent, t->saved_client->pers.mh_wanted_name);
}

mh_rejoin_t MH_CheckRejoin(edict_t *ent, const teamplayer_t *t) {
    const client_persistent_t *pers = &ent->client->pers;
    const client_persistent_t *saved = &t->saved_client->pers;

    if (!MH_Active() || saved->mh_status != MH_VERIFIED || MH_OwnsPlace(ent, t)) {
        return MH_REJOIN_OK;
    }
    if (pers->mh_status == MH_VERIFIED || !MH_HasNick(saved, pers->mh_wanted_name)) {
        return MH_REJOIN_NO;
    }
    if (pers->mh_status == MH_UNKNOWN) {
        return MH_REJOIN_OK;    // API down, fails open like everything else
    }
    if (MH_SameAddress(&pers->address, &saved->address)
            && (unsigned)time(NULL) - t->dropped_at <= (unsigned)mh_rejoin_secs->value) {
        return MH_REJOIN_OK;
    }
    return MH_REJOIN_IDENTIFY;
}

void MH_Rejoined(edict_t *ent, teamplayer_t *t) {
    client_persistent_t *pers = &ent->client->pers;
    const client_persistent_t *saved = &t->saved_client->pers;

    if (pers->mh_status == MH_VERIFIED) {
        // identified on this connection: the old token is on its way out
        Q_strncpy(t->identity, pers->mh_identity, sizeof(t->identity) - 1);
        return;
    }
    if (saved->mh_status != MH_VERIFIED || pers->mh_status == MH_UNKNOWN) {
        return;
    }

    // it's them (MH_CheckRejoin): as if they had never been away
    MH_ClearLink(ent);
    pers->mh_check_seq++;   // drop the name check in flight
    pers->mh_status = MH_VERIFIED;
    Q_strncpy(pers->mh_identity, saved->mh_identity, sizeof(pers->mh_identity) - 1);
    pers->mh_identity_expires = saved->mh_identity_expires;
    memcpy(pers->mh_nicks, saved->mh_nicks, sizeof(pers->mh_nicks));
    G_SetNetname(ent, pers->mh_wanted_name);
    gi.dprintf("MegaHealth: %s[%s] is back in the match, still identified\n",
            pers->netname, MH_ClientIP(ent));
}

void MH_KeepConnection(edict_t *ent, const gclient_t *now) {
    client_persistent_t *pers = &ent->client->pers;

    // requests in flight are answered to this connection
    pers->address = now->pers.address;
    pers->uniqueid = now->pers.uniqueid;
    pers->download = now->pers.download;
    pers->admin = now->pers.admin;  // a join code is no admin password

    pers->mh_status = now->pers.mh_status;
    memcpy(pers->mh_wanted_name, now->pers.mh_wanted_name, sizeof(pers->mh_wanted_name));
    memcpy(pers->mh_identity, now->pers.mh_identity, sizeof(pers->mh_identity));
    pers->mh_identity_expires = now->pers.mh_identity_expires;
    memcpy(pers->mh_nicks, now->pers.mh_nicks, sizeof(pers->mh_nicks));
    pers->mh_check_seq = now->pers.mh_check_seq;
    pers->mh_check_sent = now->pers.mh_check_sent;
    memcpy(pers->mh_link_token, now->pers.mh_link_token, sizeof(pers->mh_link_token));
    memcpy(pers->mh_link_code, now->pers.mh_link_code, sizeof(pers->mh_link_code));
    pers->mh_link_expires = now->pers.mh_link_expires;
    pers->mh_link_next = now->pers.mh_link_next;
    pers->mh_link_reminded = now->pers.mh_link_reminded;
    pers->mh_link_seq = now->pers.mh_link_seq;
    pers->mh_link_busy = now->pers.mh_link_busy;
}

/**
 * identify: show the code to enter on the website again (or get a new one).
 */
void MH_Identify_f(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;

    if (!MH_Active()) {
        gi.cprintf(ent, PRINT_HIGH, "MegaHealth identify is not enabled on this server.\n");
        return;
    }

    if (pers->mh_status == MH_VERIFIED) {
        gi.cprintf(ent, PRINT_HIGH, "You are already identified.\n");
        return;
    }

    if (pers->mh_status == MH_PENDING || pers->mh_status == MH_UNKNOWN) {
        // the code shows up by itself once the site says the name is registered
        MH_RetryCheck(ent, (unsigned)time(NULL), MH_CHECK_AGAIN);
        gi.cprintf(ent, PRINT_HIGH, "Checking your name on MegaHealth, try again in a moment.\n");
        return;
    }

    if (pers->mh_status != MH_FAKE) {
        gi.cprintf(ent, PRINT_HIGH,
                "Your name is not a registered MegaHealth nick, nothing to identify.\n");
        return;
    }

    if (pers->mh_link_token[0] && pers->mh_link_expires > (unsigned)time(NULL) + 30) {
        pers->mh_link_reminded = 0;     // show it again right away
        pers->mh_link_next = 0;
        return;
    }
    if (!pers->mh_link_busy) {
        MH_StartLink(ent);
    }
}

/**
 * Is this player held back from chat / teams? Only while the API answered
 * that they are not identified. Fails open: unknown status (API down,
 * MegaHealth disabled) never holds anyone back. Admins and MVD clients never.
 */
static qboolean MH_Unverified(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;

    if (!MH_Active() || pers->admin || pers->mvdclient) {
        return false;
    }

    return pers->mh_status == MH_PENDING || pers->mh_status == MH_UNREGISTERED
            || pers->mh_status == MH_FAKE;
}

/**
 * Tell an unverified player what to do. "what" completes "Only identified
 * MegaHealth players can ...".
 */
static void MH_TellUnverified(edict_t *ent, const char *what) {
    switch (ent->client->pers.mh_status) {
    case MH_PENDING:
        gi.cprintf(ent, PRINT_HIGH, "Checking your name on MegaHealth, try again in a moment.\n");
        break;
    case MH_UNREGISTERED:
        gi.cprintf(ent, PRINT_HIGH,
                "Only identified MegaHealth players can %s.\n"
                "Register your nick at %s, then rejoin with it.\n", what, MH_SiteHint());
        break;
    default:    // MH_FAKE
        gi.cprintf(ent, PRINT_HIGH,
                "Only identified MegaHealth players can %s.\n"
                "Type \"identify\" to see your code and enter it at %s\n", what, MH_SiteHint());
        break;
    }
}

/**
 * May this player chat? Tells the player why when not.
 */
qboolean MH_ChatAllowed(edict_t *ent) {
    if (!mh_chat_verified_only->value || !MH_Unverified(ent)) {
        return true;
    }
    MH_TellUnverified(ent, "chat here");
    return false;
}

/**
 * May this player join a team? "asker" is who tried to put them there (a
 * captain picking them) and is told instead, NULL when it's the player.
 */
qboolean MH_TeamAllowed(edict_t *ent, edict_t *asker) {
    if (!mh_teams_verified_only->value || !MH_Unverified(ent)) {
        return true;
    }
    if (asker && asker != ent) {
        gi.cprintf(asker, PRINT_HIGH,
                "%s is not identified on MegaHealth and can't join a team.\n",
                ent->client->pers.netname);
    } else {
        MH_TellUnverified(ent, "join a team");
    }
    return false;
}

/**
 * A player on a team turned out to be unverified (renamed during warmup, or
 * during a match and then put back on the team after it or on a new map): move
 * them to the spectators. Never during a match, that would wreck it. Still
 * waiting for the answer: MH_CheckFinished calls this again.
 */
void MH_CheckTeam(edict_t *ent) {
    if (!mh_teams_verified_only->value || !ent->client->pers.team
            || tdm_match_status >= MM_PLAYING || !MH_Unverified(ent)
            || ent->client->pers.mh_status == MH_PENDING) {
        return;
    }

    gi.cprintf(ent, PRINT_HIGH, "You were moved to the spectators.\n");
    MH_TellUnverified(ent, "join a team");
    TDM_LeftTeam(ent, true);
    TDM_TeamsChanged();
    TDM_ResetTeamSkinsForSpecs(ent);
    respawn(ent);
    TDM_UpdateHud(ent, true);
}

/**
 * Who plays a match keeps their name from the countdown to the scoreboard:
 * they were let on the team because of it. Also for admins and for the
 * player's own other nick.
 */
qboolean MH_NameLocked(edict_t *ent) {
    return MH_Active() && mh_teams_verified_only->value
            && ent->client->pers.team && tdm_match_status >= MM_COUNTDOWN
            && tdm_match_status < MM_SCOREBOARD;
}

/**
 * mhstatus
 */
void MH_Status_f(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;
    const char *s;

    if (!MH_Active()) {
        gi.cprintf(ent, PRINT_HIGH, "MegaHealth is not enabled on this server.\n");
        return;
    }

    switch (pers->mh_status) {
    case MH_PENDING:      s = "checking..."; break;
    case MH_UNREGISTERED: s = "name not registered"; break;
    case MH_FAKE:         s = "registered name, NOT identified"; break;
    case MH_VERIFIED:     s = "identified"; break;
    default:              s = "unknown (API unreachable)"; break;
    }

    gi.cprintf(ent, PRINT_HIGH, "MegaHealth: %s\n", s);
}

/*
 * ---------------------------------------------------------------------------
 * Calling players on Discord
 * ---------------------------------------------------------------------------
 */

/**
 * /server/call response. size = players per team
 */
static void MH_CallFinished(edict_t *ent, int code, const char *body,
        size_t len, int size) {
    char status[16], wait[16];

    (void)len;

    if (code != 200 || !body || !JSON_GetString(body, "status", status, sizeof(status))) {
        gi.dprintf("MegaHealth: calling players failed (HTTP %d).\n", code);
        Q_strncpy(status, "failed", sizeof(status) - 1);
    }

    if (!strcmp(status, "sent") || !strcmp(status, "queued")) {
        gi.bprintf(PRINT_HIGH, "Players for %dv%d were called on Discord.\n", size, size);
        return;
    }

    if (!ent) {
        return;     // player left
    }

    if (!strcmp(status, "cooldown")) {
        if (!JSON_GetString(body, "wait", wait, sizeof(wait))) {
            wait[0] = '\0';
        }
        gi.cprintf(ent, PRINT_HIGH,
                "Players were called a moment ago, try again in %d seconds.\n", atoi(wait));
    } else if (!strcmp(status, "off")) {
        gi.cprintf(ent, PRINT_HIGH, "Calling players on Discord is not enabled.\n");
    } else {
        gi.cprintf(ent, PRINT_HIGH, "Could not call players on Discord, try again later.\n");
    }
}

/**
 * "!1v1" to "!4v4" in chat: the site asks for players on Discord,
 * with this server's name and address. The site limits how often.
 */
void MH_ChatCommand(edict_t *ent, const char *text) {
    char json[64];
    int size;

    if (!MH_Active() || text[0] != '!' || text[1] < '1' || text[1] > '4'
            || (text[2] != 'v' && text[2] != 'V') || text[3] != text[1]
            || text[4 + strspn(text + 4, " \n")]) {
        return;
    }
    size = text[1] - '0';

    Com_sprintf(json, sizeof(json), "{\"size\":%d}", size);
    if (!HTTP_ApiPost(mh_api_url->string, "/server/call", mh_api_key->string,
            json, ent, MH_CallFinished, size)) {
        gi.cprintf(ent, PRINT_HIGH, "Could not call players on Discord, try again later.\n");
    }
}

/*
 * ---------------------------------------------------------------------------
 * Link flow
 * ---------------------------------------------------------------------------
 */

static void MH_ClearLink(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;

    pers->mh_link_token[0] = '\0';
    pers->mh_link_code[0] = '\0';
    pers->mh_link_expires = 0;
    pers->mh_link_next = 0;
    pers->mh_link_reminded = 0;
    pers->mh_link_busy = false;
    pers->mh_link_seq++;    // drop answers still in flight
}

static void MH_ShowLinkCode(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;
    const char *c = pers->mh_link_code;
    char a[4], b[4];

    // colored like the OpenTDM join code
    Q_strncpy(a, c, 3);
    Q_strncpy(b, c + 3, 3);
    TDM_SetColorText(a);
    TDM_SetColorText(b);

    gi.centerprintf(ent,
            "The name \"%s\" is registered.\n"
            "If it's yours, sign in at\n"
            "%s\n"
            "and enter this code:\n"
            "\n"
            "%s %s\n",
            pers->mh_wanted_name, MH_SiteHint(), a, b);

    gi.cprintf(ent, PRINT_HIGH,
            "\nThe name \"%s\" is registered on MegaHealth.\n"
            "If it is yours, sign in at %s and enter the code %s %s\n"
            "(type \"identify\" to see it again)\n\n",
            pers->mh_wanted_name, MH_SiteHint(), a, b);

    pers->mh_link_reminded = (unsigned)time(NULL);
}

/**
 * /player/link/start response.
 */
static void MH_LinkStarted(edict_t *ent, int code, const char *body,
        size_t len, int seq) {
    client_persistent_t *pers;
    char link_code[sizeof(pers->mh_link_code)];
    unsigned now = (unsigned)time(NULL);
    int ttl;
    size_t i;

    (void)len;

    if (!ent) {
        return;
    }
    pers = &ent->client->pers;
    if (seq != pers->mh_link_seq) {
        return;
    }
    pers->mh_link_busy = false;

    if (pers->mh_status != MH_FAKE) {
        return;
    }

    if (code != 200 || !body
            || !JSON_GetString(body, "token", pers->mh_link_token, sizeof(pers->mh_link_token))
            || !JSON_GetString(body, "code", link_code, sizeof(link_code))
            || strlen(link_code) != 6) {
        pers->mh_link_token[0] = '\0';
        pers->mh_link_next = now + MH_LINK_RETRY;
        gi.dprintf("MegaHealth: could not start link for %s (HTTP %d).\n",
                pers->mh_wanted_name, code);
        gi.cprintf(ent, PRINT_HIGH,
                "\nThe name \"%s\" is registered on MegaHealth.\n"
                "Could not get an identify code right now, type \"identify\" to try again.\n\n",
                pers->mh_wanted_name);
        return;
    }

    for (i = 0; i < 6; i++) {
        if (link_code[i] < '0' || link_code[i] > '9') {
            pers->mh_link_token[0] = '\0';
            return;
        }
    }

    if (!JSON_GetInt(body, "expires_in", &ttl) || ttl < 30 || ttl > 3600) {
        ttl = 300;
    }

    Q_strncpy(pers->mh_link_code, link_code, sizeof(pers->mh_link_code) - 1);
    pers->mh_link_expires = now + (unsigned)ttl;
    pers->mh_link_next = now + MH_LINK_POLL;
    MH_ShowLinkCode(ent);
}

static void MH_StartLink(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;
    char name[MH_NICK_LEN * 6 + 1];
    char json[512];

    MH_ClearLink(ent);

    JSON_Escape(name, sizeof(name), pers->mh_wanted_name);
    Com_sprintf(json, sizeof(json), "{\"name\":\"%s\",\"ip\":\"%s\"}",
            name, MH_ClientIP(ent));

    if (!HTTP_ApiPost(mh_api_url->string, "/player/link/start", mh_api_key->string,
            json, ent, MH_LinkStarted, pers->mh_link_seq)) {
        pers->mh_link_next = (unsigned)time(NULL) + MH_LINK_RETRY;
        return;
    }
    pers->mh_link_busy = true;
}

/**
 * /player/link/poll response.
 */
static void MH_LinkPolled(edict_t *ent, int code, const char *body,
        size_t len, int seq) {
    client_persistent_t *pers;
    char status[16];

    (void)len;

    if (!ent) {
        return;
    }
    pers = &ent->client->pers;
    if (seq != pers->mh_link_seq) {
        return;
    }
    pers->mh_link_busy = false;

    if (code != 200 || !body || !JSON_GetString(body, "status", status, sizeof(status))) {
        return;     // try again on the next poll
    }

    if (!strcmp(status, "ok")) {
        if (pers->mh_status == MH_FAKE) {
            MH_Identified(ent, body);
        } else {
            MH_ClearLink(ent);
        }
    } else if (!strcmp(status, "expired")) {
        MH_ClearLink(ent);
        if (pers->mh_status == MH_FAKE) {
            gi.cprintf(ent, PRINT_HIGH, "Your MegaHealth code expired, type \"identify\" for a new one.\n");
        }
    }
}

static void MH_PollLink(edict_t *ent) {
    client_persistent_t *pers = &ent->client->pers;
    char json[128];

    Com_sprintf(json, sizeof(json), "{\"token\":\"%s\"}", pers->mh_link_token);
    if (HTTP_ApiPost(mh_api_url->string, "/player/link/poll", mh_api_key->string,
            json, ent, MH_LinkPolled, pers->mh_link_seq)) {
        pers->mh_link_busy = true;
    }
}

/**
 * The site doesn't take this player's identity much longer: they identify
 * again. Only between matches, a running one still counts.
 */
static void MH_CheckExpired(edict_t *ent, unsigned now) {
    client_persistent_t *pers = &ent->client->pers;

    if (pers->mh_status != MH_VERIFIED || !pers->mh_identity_expires
            || now < pers->mh_identity_expires || tdm_match_status != MM_WARMUP) {
        return;
    }
    gi.cprintf(ent, PRINT_HIGH, "You identified a long time ago, please identify again.\n");
    gi.dprintf("MegaHealth: %s[%s] has to identify again\n",
            pers->netname, MH_ClientIP(ent));
    MH_ClearIdentity(ent);
    pers->mh_status = MH_UNKNOWN;
    MH_NameChanged(ent, pers->mh_wanted_name);
}

/**
 * Called every server frame: polls pending links and re-shows the code.
 */
void MH_RunFrame(void) {
    static unsigned last;
    unsigned now;
    edict_t *ent;
    int i, connected = 0;

    if (!MH_Active()) {
        return;
    }

    MH_LiveFrame();
    MH_DemoFrame();

    now = (unsigned)time(NULL);
    if (now == last) {
        return;     // once a second is plenty
    }
    last = now;

    for (i = 1; i <= game.maxclients; i++) {
        client_persistent_t *pers;

        ent = g_edicts + i;
        if (ent->client && ent->client->pers.connected) {
            connected++;
        }
        if (!ent->inuse || !ent->client) {
            continue;
        }
        pers = &ent->client->pers;
        MH_CheckExpired(ent, now);
        // who plays a match is left alone until it is over
        if (!MH_NameLocked(ent)) {
            MH_RetryCheck(ent, now, MH_CHECK_RETRY);
        }
        if (pers->mh_status != MH_FAKE || pers->mh_link_busy) {
            continue;
        }

        if (!pers->mh_link_token[0]) {
            // a failed start is retried once in a while
            if (pers->mh_link_next && now >= pers->mh_link_next) {
                MH_StartLink(ent);
            }
            continue;
        }

        if (now >= pers->mh_link_expires) {
            MH_ClearLink(ent);
            gi.cprintf(ent, PRINT_HIGH, "Your MegaHealth code expired, type \"identify\" for a new one.\n");
            continue;
        }

        if (now - pers->mh_link_reminded >= MH_LINK_REMIND) {
            MH_ShowLinkCode(ent);
        }

        if (now >= pers->mh_link_next) {
            pers->mh_link_next = now + MH_LINK_POLL;
            MH_PollLink(ent);
        }
    }

    if (!connected) {
        MH_ResolveSite();   // nobody here to notice if it blocks
    }
}

/*
 * Match demo uploads.
 *
 * TDM_StopMVD queues the finished MVD with its match_id. The queue is kept in
 * <gamedir>/demos/mh_uploads.txt ("match_id<TAB>path" lines) so a restart
 * doesn't lose it. One upload at a time, speed capped. While the site can't
 * take any (down, unreachable, disk full, daily limit) all of them wait, as
 * long as it takes. Only an answer about the demo itself counts as a try (404
 * until the match's events have arrived).
 *
 * While a match is recorded, demos/mh_recording.txt says which file is whose
 * ("match_id<TAB>path now<TAB>path when closed"). Still there at the start: the
 * server died in that match, its demo is repaired and queued like the others.
 */

#define MH_MAX_DEMO_QUEUE   512
#define MH_DEMO_MAX_TRIES   20
#define MH_DEMO_MAX_WAIT    600     // s between tries

typedef struct {
    char match_id[32];
    char path[MH_MAX_PATH];
    int tries;
    time_t not_before;
} mh_demo_t;

static mh_demo_t demo_queue[MH_MAX_DEMO_QUEUE];
static int demo_count;
static qboolean demo_loaded;
static qboolean demo_busy;
static int demo_site_fails;         // in a row
static time_t demo_site_next;       // no upload before this

/**
 * Where q2pro writes this mod's files (demos, logs): homedir if set,
 * otherwise basedir, plus the game folder.
 */
const char *MH_GameDir(void) {
    static char dir[MH_MAX_PATH];
    cvar_t *home = gi.cvar("homedir", "", 0);
    cvar_t *base = gi.cvar("basedir", ".", 0);
    cvar_t *game = gi.cvar("game", "", 0);

    Com_sprintf(dir, sizeof(dir), "%s/%s",
            home->string[0] ? home->string : base->string,
            game->string[0] ? game->string : "baseq2");
    return dir;
}

/**
 * Write to a new file next to path, MH_ReplaceEnd puts it in its place.
 */
FILE *MH_ReplaceBegin(const char *path) {
    return fopen(va("%s.new", path), "wb");
}

/**
 * Returns false, and leaves the old file alone, if anything went wrong (f is
 * NULL if it couldn't be opened). No fsync: it can take longer than a frame.
 */
qboolean MH_ReplaceEnd(FILE *f, const char *path) {
    char tmp[MH_MAX_PATH + 8];
    qboolean ok;

    if (!f) {
        return false;
    }
    Com_sprintf(tmp, sizeof(tmp), "%s.new", path);
    ok = !ferror(f);
    if (fclose(f)) {
        ok = false;
    }
#ifdef _WIN32
    if (ok) {
        remove(path);   // rename doesn't replace here
    }
#endif
    if (!ok || rename(tmp, path)) {
        remove(tmp);
        return false;
    }
    return true;
}

static const char *MH_DemoQueueFile(void) {
    return va("%s/demos/mh_uploads.txt", MH_GameDir());
}

static void MH_SaveDemoQueue(void) {
    char path[MH_MAX_PATH];
    FILE *f;
    int i;

    Q_strncpy(path, MH_DemoQueueFile(), sizeof(path) - 1);
    if (!demo_count) {
        remove(path);
        return;
    }
    f = MH_ReplaceBegin(path);
    for (i = 0; f && i < demo_count; i++) {
        fprintf(f, "%s\t%s\n", demo_queue[i].match_id, demo_queue[i].path);
    }
    if (!MH_ReplaceEnd(f, path)) {
        gi.dprintf("MegaHealth: can't write %s\n", path);
    }
}

static const char *MH_RecordingFile(void) {
    return va("%s/demos/mh_recording.txt", MH_GameDir());
}

void MH_DemoClosed(void) {
    remove(MH_RecordingFile());
}

#define MVD_MAX_MSG     0x8000      // q2pro's MAX_MSGLEN

/**
 * Copy a demo the server didn't get to close, up to the last message that is
 * there as a whole, and end it the way q2pro does. Without that it plays too,
 * but stops with an error. An MVD is "MVD2", then messages: a 16 bit length
 * (little endian) and that many bytes; length 0 is the end.
 */
static qboolean MH_RepairDemo(const char *from, const char *to) {
    static unsigned char msg[2 + MVD_MAX_MSG];
    FILE *in, *out;
    size_t len;
    int n = 0;

    in = fopen(from, "rb");
    if (!in) {
        return false;
    }
    if (fread(msg, 1, 4, in) != 4 || memcmp(msg, "MVD2", 4)) {
        fclose(in);
        return false;
    }
    out = MH_ReplaceBegin(to);
    if (out) {
        fwrite("MVD2", 1, 4, out);
        while (fread(msg, 1, 2, in) == 2) {
            len = msg[0] | (msg[1] << 8);
            if (!len || len > MVD_MAX_MSG || fread(msg + 2, 1, len, in) != len) {
                break;
            }
            fwrite(msg, 1, 2 + len, out);
            n++;
        }
        fwrite("\0\0", 1, 2, out);
    }
    fclose(in);
    if (!MH_ReplaceEnd(out, to)) {
        return false;
    }
    if (!n) {
        remove(to);
        return false;
    }
    remove(from);
    return true;
}

/** The last run ended in the middle of a match: save its demo. */
static void MH_RecoverDemo(void) {
    char line[MH_MAX_PATH * 2 + 64];
    char *cur, *final, *nl;
    FILE *f;
    int i;

    f = fopen(MH_RecordingFile(), "r");
    if (!f) {
        return;
    }
    if (!fgets(line, sizeof(line), f)) {
        line[0] = '\0';
    }
    fclose(f);
    MH_DemoClosed();

    nl = strchr(line, '\n');
    cur = strchr(line, '\t');
    final = cur ? strchr(cur + 1, '\t') : NULL;
    if (!nl || !final) {
        return;
    }
    *nl = *cur++ = *final++ = '\0';

    for (i = 0; i < demo_count; i++) {
        if (!strcmp(demo_queue[i].path, final)) {
            return;     // it was closed and queued, only this file was left
        }
    }
    if (MH_RepairDemo(cur, final)) {
        gi.dprintf("MegaHealth: demo of match %s was cut off by a crash, repaired.\n", line);
    } else {
        f = fopen(final, "rb");     // closed, but not queued yet?
        if (!f) {
            gi.dprintf("MegaHealth: demo of match %s was cut off by a crash, can't repair %s\n",
                    line, cur);
            return;
        }
        fclose(f);
    }
    MH_QueueDemoUpload(final, line);
}

static void MH_ReadDemoQueue(void) {
    FILE *f;
    char line[MH_MAX_PATH + 64];
    char *tab, *nl;
    mh_demo_t *d;

    f = fopen(MH_DemoQueueFile(), "r");
    if (!f) {
        return;
    }
    while (demo_count < MH_MAX_DEMO_QUEUE && fgets(line, sizeof(line), f)) {
        nl = strchr(line, '\n');
        if (nl) {
            *nl = '\0';
        }
        tab = strchr(line, '\t');
        if (!tab || tab == line || !tab[1]) {
            continue;
        }
        *tab = '\0';
        d = &demo_queue[demo_count++];
        Q_strncpy(d->match_id, line, sizeof(d->match_id) - 1);
        Q_strncpy(d->path, tab + 1, sizeof(d->path) - 1);
        d->tries = 0;
        d->not_before = 0;
    }
    fclose(f);
    if (demo_count) {
        gi.dprintf("MegaHealth: %d demo upload(s) pending.\n", demo_count);
    }
}

/** What the last run left (once per process). */
static void MH_LoadDemoQueue(void) {
    if (demo_loaded) {
        return;
    }
    demo_loaded = true;
    MH_ReadDemoQueue();
    MH_RecoverDemo();
}

void MH_DemoRecording(const char *cur, const char *final, const char *match_id) {
    char path[MH_MAX_PATH];
    FILE *f;

    if (!MH_Active() || !mh_demo_upload->value || !match_id[0]) {
        return;
    }
    MH_LoadDemoQueue();     // before this replaces what the last run left
    Q_strncpy(path, MH_RecordingFile(), sizeof(path) - 1);
    f = MH_ReplaceBegin(path);
    if (f) {
        fprintf(f, "%s\t%s\t%s\n", match_id, cur, final);
    }
    if (!MH_ReplaceEnd(f, path)) {
        gi.dprintf("MegaHealth: can't write %s\n", path);
    }
}

static void MH_DropDemo(int i) {
    demo_count--;
    if (i < demo_count) {
        memmove(&demo_queue[i], &demo_queue[i + 1],
                (demo_count - i) * sizeof(demo_queue[0]));
    }
    MH_SaveDemoQueue();
}

/** the first one failed, the next one gets a turn */
static void MH_DemoToBack(void) {
    mh_demo_t tmp = demo_queue[0];

    if (demo_count > 1) {
        memmove(&demo_queue[0], &demo_queue[1], (demo_count - 1) * sizeof(demo_queue[0]));
        demo_queue[demo_count - 1] = tmp;
        MH_SaveDemoQueue();
    }
}

void MH_QueueDemoUpload(const char *path, const char *match_id) {
    mh_demo_t *d;

    if (!MH_Active() || !mh_demo_upload->value || !match_id || !match_id[0]) {
        return;
    }
    MH_LoadDemoQueue();
    if (demo_count >= MH_MAX_DEMO_QUEUE) {
        gi.dprintf("MegaHealth: demo upload queue full, %s not uploaded.\n", path);
        return;
    }

    d = &demo_queue[demo_count++];
    Q_strncpy(d->match_id, match_id, sizeof(d->match_id) - 1);
    Q_strncpy(d->path, path, sizeof(d->path) - 1);
    d->tries = 0;
    // mvdstop runs from the command buffer: let q2pro close the file first
    d->not_before = time(NULL) + 5;
    MH_SaveDemoQueue();
}

/** s to wait after the n-th failure in a row */
static int MH_DemoWait(int n) {
    return n < MH_DEMO_MAX_WAIT / 30 ? 30 * n : MH_DEMO_MAX_WAIT;
}

static void MH_DemoUploaded(int code) {
    mh_demo_t *d;

    demo_busy = false;
    if (!demo_count) {
        return;
    }
    d = &demo_queue[0];

    // network error, bad key / not approved, limit reached, site in trouble:
    // says nothing about this demo, the others would fail too
    if (!code || code == 401 || code == 403 || code == 429 || code >= 500) {
        if (!demo_site_fails++) {
            gi.dprintf("MegaHealth: the site takes no demos right now (HTTP %d), %d waiting.\n",
                    code, demo_count);
        }
        demo_site_next = time(NULL) + MH_DemoWait(demo_site_fails);
        MH_DemoToBack();
        return;
    }
    demo_site_fails = 0;

    if (code == 200) {
        gi.dprintf("MegaHealth: demo of match %s uploaded.\n", d->match_id);
        if (!mh_demo_keep->value) {
            remove(d->path);
        }
        MH_DropDemo(0);
        return;
    }

    // bad file / too large / not ours: retrying won't help
    if (code == 400 || code == 413) {
        gi.dprintf("MegaHealth: demo of match %s rejected (%d), dropped.\n",
                d->match_id, code);
        MH_DropDemo(0);
        return;
    }

    // the site doesn't know the match yet (404): no wonder while we still
    // have its events
    if (!MH_EventsWaiting(d->match_id)) {
        d->tries++;
    }
    if (d->tries >= MH_DEMO_MAX_TRIES) {
        gi.dprintf("MegaHealth: demo of match %s failed %d times (%d), dropped.\n",
                d->match_id, d->tries, code);
        MH_DropDemo(0);
        return;
    }
    d->not_before = time(NULL) + MH_DemoWait(d->tries ? d->tries : 1);
    MH_DemoToBack();
}

static void MH_DemoFrame(void) {
    mh_demo_t *d;
    FILE *f;
    time_t now;
    int i;
    char url[512];

    if (demo_busy || !demo_count || !mh_demo_upload->value) {
        return;
    }

    now = time(NULL);
    if (now < demo_site_next) {
        return;
    }
    for (i = 0; i < demo_count; i++) {
        if (demo_queue[i].not_before <= now) {
            break;
        }
    }
    if (i == demo_count) {
        return;
    }
    // the one we try is always first, so the callback knows which it was
    if (i) {
        mh_demo_t tmp = demo_queue[i];
        memmove(&demo_queue[1], &demo_queue[0], i * sizeof(demo_queue[0]));
        demo_queue[0] = tmp;
    }
    d = &demo_queue[0];

    f = fopen(d->path, "rb");
    if (!f) {
        gi.dprintf("MegaHealth: demo %s is gone, not uploaded.\n", d->path);
        MH_DropDemo(0);
        return;
    }
    fclose(f);

    Com_sprintf(url, sizeof(url), "%s/match/mvd?match_id=%s",
            mh_api_url->string, d->match_id);
    if (HTTP_UploadFile(url, mh_api_key->string, d->path,
            (long)mh_demo_upload_kbps->value, MH_DemoUploaded)) {
        demo_busy = true;
    } else {
        d->not_before = now + 30;
    }
}
