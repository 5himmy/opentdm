/**
 * MegaHealth network integration: registered nick protection and identify.
 *
 * Flow:
 *  - Whenever a player's name is set (first join or a name change) the name
 *    is checked against the MegaHealth API.
 *  - If it belongs to a registered player and this client is not verified,
 *    the name is masked server-side as "<name>[FAKE]".
 *  - The server shows a 6 digit code on screen; the player enters it on the
 *    website and the server polls until it was claimed, then removes the
 *    mask. No typing or pasting in the Q2 console needed.
 *
 * Everything fails open: if the API is unconfigured or unreachable nobody
 * gets marked [FAKE].
 */
#ifndef G_MH_H
#define G_MH_H

#define MH_FAKE_SUFFIX      "[FAKE]"
#define MH_MAX_NICKS        4
#define MH_NICK_LEN         16
#define MH_MAX_PATH         256     // demo paths (MAX_OSPATH is only 128)

typedef enum {
    MH_UNKNOWN,         // not checked (disabled, api down, mvd client...)
    MH_PENDING,         // check in flight
    MH_UNREGISTERED,    // name is free, nothing to do
    MH_FAKE,            // registered name, not verified: masked
    MH_VERIFIED         // identified as the owner
} mh_status_t;

extern cvar_t *mh_enabled;
extern cvar_t *mh_api_url;
extern cvar_t *mh_api_key;
extern cvar_t *mh_site_url;
extern cvar_t *mh_chat_verified_only;
extern cvar_t *mh_teams_verified_only;
extern cvar_t *mh_demo_upload;
extern cvar_t *mh_demo_upload_kbps;
extern cvar_t *mh_demo_keep;
extern cvar_t *mh_green_names;

void MH_InitCvars(void);

// identified on MegaHealth (the [FAKE] check passed or "identify" worked)
qboolean MH_IsIdentified(const gclient_t *cl);

// name to show on the scoreboard / crosshair: green if identified
const char *MH_GreenName(const char *name, qboolean identified);

// MegaHealth configured (enabled, API url and key set)
qboolean MH_Active(void);
void MH_LevelInit(void);

// look up the site's address again when it is due. Blocks: not during a match
void MH_ResolveSite(void);

// called by ClientUserinfoChanged after the player's name was (re)set
void MH_NameChanged(edict_t *ent, const char *name);

// a player who was here before the map change is in the game again
void MH_NextLevel(edict_t *ent);

// every server frame: polls pending website links, uploads demos
void MH_RunFrame(void);

// where q2pro writes this mod's files: <homedir or basedir>/<game>
const char *MH_GameDir(void);

// replace a file as a whole: a crash, power cut or full disk leaves the old one
FILE *MH_ReplaceBegin(const char *path);
qboolean MH_ReplaceEnd(FILE *f, const char *path);

// a match MVD was closed: upload it for this match_id once q2pro let go of it
void MH_QueueDemoUpload(const char *path, const char *match_id);

// the running match's demo: cur while it records, final once it is closed. If
// the server dies in between, the next start repairs and uploads it
void MH_DemoRecording(const char *cur, const char *final, const char *match_id);
void MH_DemoClosed(void);

// "identify" client command: show the website code again
void MH_Identify_f(edict_t *ent);

// say / say_team / talk: only identified players may chat (prints why not)
qboolean MH_ChatAllowed(edict_t *ent);

// joining a team: only identified players (asker = who tries to add them)
qboolean MH_TeamAllowed(edict_t *ent, edict_t *asker);
void MH_CheckTeam(edict_t *ent);

// on a team from the countdown to the scoreboard: the name stays as it is
qboolean MH_NameLocked(edict_t *ent);

/*
 * Getting back into a match after a disconnect. The join code alone is enough
 * for the place of someone who wasn't identified. For an identified player's
 * place it has to be them: same address and nick a few minutes later
 * (mh_rejoin_secs), or identified again.
 */
typedef enum {
    MH_REJOIN_OK,
    MH_REJOIN_IDENTIFY,     // their nick, but they have to identify first
    MH_REJOIN_NO            // someone else's place
} mh_rejoin_t;

extern cvar_t *mh_rejoin_secs;
extern cvar_t *mh_rejoin_extra;

// may this player, who knows the join code, take the place of t?
mh_rejoin_t MH_CheckRejoin(edict_t *ent, const teamplayer_t *t);

// identified as the (identified) player who left this place
qboolean MH_OwnsPlace(edict_t *ent, const teamplayer_t *t);

// they get the place of t: identified again, stats go to the right account
void MH_Rejoined(edict_t *ent, teamplayer_t *t);

// the saved client was copied over this one: keep what belongs to the connection
void MH_KeepConnection(edict_t *ent, const gclient_t *now);

qboolean MH_SameAddress(const netadr_t *a, const netadr_t *b);

// "mhstatus" client command: show your own MegaHealth status
void MH_Status_f(edict_t *ent);

// normalized form used for nick comparisons, must match web/src/lib/nick.ts
void MH_NormalizeName(const char *in, char *out, size_t out_size);

// a chat line that was let through: "!2v2" asks for players on Discord
void MH_ChatCommand(edict_t *ent, const char *text);

/*
 * Live matches (g_mh_live.c): the site sees every match as it is played and
 * always gets its end, see docs/plans/live-match.md.
 */
// "Fight!": the match is live
void MH_MatchStarted(void);
// a player died (after the score was updated); mod_raw = meansOfDeath
void MH_Frag(edict_t *victim, edict_t *killer, int mod_raw);
// "a" / "b" / "tie", or "none" if the match was cut short
const char *MH_Winner(const matchinfo_t *match, const char *status);
// the match is over for any reason; stats = end of match JSON or NULL
void MH_MatchEnded(matchinfo_t *match, const char *status, const char *stats);
// events left by the last run, and a match a crash cut off
void MH_LoadOutbox(void);
qboolean MH_EventsWaiting(const char *match_id);
// every frame: watch the live match, send waiting events
void MH_LiveFrame(void);
// game shutdown: deliver what's waiting, a few seconds at most
void MH_Shutdown(void);

#endif
