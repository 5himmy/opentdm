/**
 * MegaHealth live matches (docs/plans/live-match.md).
 *
 * Everything that happens during a match goes to the site as numbered events
 * (POST <mh_api_url>/match/event): start (settings, lineup), frags, timelimit
 * changes, overtime, sudden death, timeouts, players joining / leaving, a tick
 * every 15 s when nothing else happened, and the end with the full stats.
 *
 * Every match gets an end, whatever happens:
 *  - every path that stops a match ends in HTTP_PostMatchEndWithStats ->
 *    MH_MatchEnded (normal end, forfeit, abort, restart, map change, mode
 *    vote, server shutdown); MH_LiveFrame closes a match that left the playing
 *    states without one as "aborted" (safety net).
 *  - events go to an outbox first, kept in <gamedir>/mh_outbox.txt, and are
 *    resent until the site answered, also after a restart.
 *  - while a match runs, <gamedir>/mh_live.txt holds its id / seq / clock /
 *    score. Still there at startup = the server died mid-match: the match is
 *    ended as "crashed" from it.
 */
#include <stdarg.h>
#include <stdlib.h>
#include <time.h>

#include "g_local.h"
#include "g_tdm.h"
#include "g_mh.h"
#include "g_mh_json.h"

#define MH_TICK_SECS        15      // heartbeat while nothing happens
#define MH_SEND_EVERY       1       // s between batches (frags get batched)
#define MH_BATCH_EVENTS     200
#define MH_BATCH_BYTES      (900 * 1024)
#define MH_OUTBOX_MAX       20000
#define MH_CRASH_SEQ_GAP    1000    // see MH_RecoverCrashedMatch
#define MH_LINE_MAX         (256 * 1024)

/* ---------------------------------------------------------------------------
 * small growable string
 * ------------------------------------------------------------------------- */

typedef struct {
    char *s;
    size_t len, cap;
} mh_buf_t;

static void B_Reserve(mh_buf_t *b, size_t more) {
    size_t need = b->len + more + 1;
    char *n;

    if (need <= b->cap) {
        return;
    }
    b->cap = b->cap ? b->cap : 256;
    while (b->cap < need) {
        b->cap *= 2;
    }
    n = realloc(b->s, b->cap);
    if (!n) {
        gi.error("MegaHealth: out of memory");
    }
    b->s = n;
}

static void B_Add(mh_buf_t *b, const char *str) {
    size_t n = strlen(str);

    B_Reserve(b, n);
    memcpy(b->s + b->len, str, n + 1);
    b->len += n;
}

static void B_Printf(mh_buf_t *b, const char *fmt, ...) __attribute__ ((format (printf, 2, 3)));
static void B_Printf(mh_buf_t *b, const char *fmt, ...) {
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        return;
    }
    B_Reserve(b, (size_t)n);
    va_start(ap, fmt);
    vsnprintf(b->s + b->len, (size_t)n + 1, fmt, ap);
    va_end(ap);
    b->len += (size_t)n;
}

/** a JSON string literal, quotes included */
static void B_Str(mh_buf_t *b, const char *str) {
    char esc[1024];

    JSON_Escape(esc, sizeof(esc), str ? str : "");
    B_Add(b, "\"");
    B_Add(b, esc);
    B_Add(b, "\"");
}

static const char *B_Bool(qboolean v) {
    return v ? "true" : "false";
}

static char *MH_StrDup(const char *s) {
    size_t n = strlen(s) + 1;
    char *d = malloc(n);

    if (!d) {
        gi.error("MegaHealth: out of memory");
    }
    memcpy(d, s, n);
    return d;
}

/* ---------------------------------------------------------------------------
 * outbox
 * ------------------------------------------------------------------------- */

typedef struct {
    char match_id[32];
    int seq;
    char *json;     // the event object
} mh_event_t;

static mh_event_t *outbox;
static int outbox_count, outbox_cap;
static qboolean outbox_loaded, outbox_busy;
static time_t outbox_next_send;
static int outbox_fails;
static int outbox_suspects;     // the first n events hold one the site rejects
static qboolean outbox_unsaved; // the file misses events or ends in half a line

static void MH_File(char *out, size_t size, const char *name) {
    Com_sprintf(out, size, "%s/%s", MH_GameDir(), name);
}

static void MH_OutboxSave(void) {
    char path[MH_MAX_PATH];
    FILE *f;
    int i;

    MH_File(path, sizeof(path), "mh_outbox.txt");
    if (!outbox_count) {
        remove(path);
        outbox_unsaved = false;
        return;
    }
    f = MH_ReplaceBegin(path);
    for (i = 0; f && i < outbox_count; i++) {
        fprintf(f, "%s\t%d\t%s\n", outbox[i].match_id, outbox[i].seq, outbox[i].json);
    }
    if (!MH_ReplaceEnd(f, path)) {
        if (!outbox_unsaved) {
            gi.dprintf("MegaHealth: can't write %s\n", path);
        }
        outbox_unsaved = true;
        return;
    }
    outbox_unsaved = false;
}

/** keep an event; persist = append it to the outbox file too */
static void MH_OutboxAdd(const char *match_id, int seq, const char *json, qboolean persist) {
    mh_event_t *e;
    char path[MH_MAX_PATH];
    FILE *f;
    qboolean ok;

    if (outbox_count >= MH_OUTBOX_MAX) {
        gi.dprintf("MegaHealth: outbox full, event %s#%d dropped.\n", match_id, seq);
        return;
    }
    if (outbox_count == outbox_cap) {
        mh_event_t *n;
        outbox_cap = outbox_cap ? outbox_cap * 2 : 64;
        n = realloc(outbox, outbox_cap * sizeof(*outbox));
        if (!n) {
            gi.error("MegaHealth: out of memory");
        }
        outbox = n;
    }
    e = &outbox[outbox_count++];
    Q_strncpy(e->match_id, match_id, sizeof(e->match_id) - 1);
    e->seq = seq;
    e->json = MH_StrDup(json);

    if (!persist) {
        return;
    }
    if (outbox_unsaved) {
        MH_OutboxSave();
        return;
    }
    MH_File(path, sizeof(path), "mh_outbox.txt");
    f = fopen(path, "a");
    ok = f && fprintf(f, "%s\t%d\t%s\n", match_id, seq, json) > 0;
    if (f && fclose(f)) {
        ok = false;
    }
    if (!ok) {
        gi.dprintf("MegaHealth: can't write %s\n", path);
        outbox_unsaved = true;
    }
}

/** does the site still miss events of this match? */
qboolean MH_EventsWaiting(const char *match_id) {
    int i;

    for (i = 0; i < outbox_count; i++) {
        if (!strcmp(outbox[i].match_id, match_id)) {
            return true;
        }
    }
    return false;
}

/** drop the first n events */
static void MH_OutboxDrop(int n) {
    int i;

    if (n > outbox_count) {
        n = outbox_count;
    }
    for (i = 0; i < n; i++) {
        free(outbox[i].json);
    }
    outbox_count -= n;
    if (outbox_count) {
        memmove(outbox, outbox + n, outbox_count * sizeof(*outbox));
    }
    MH_OutboxSave();
}

/* ---------------------------------------------------------------------------
 * the running match
 * ------------------------------------------------------------------------- */

static struct {
    qboolean open;
    char match_id[32];
    int seq;
    int start_frame;
    int last_status;
    int last_end_frame;
    int last_timelimit;     // when the overtime began
    time_t last_event;
    int teams[MAX_CLIENTS];         // team per slot as last reported
    char names[MAX_CLIENTS][16];
} live;

static qboolean MH_Playing(void) {
    return tdm_match_status >= MM_PLAYING && tdm_match_status < MM_SCOREBOARD;
}

/** game clock: seconds since "Fight!", stops during timeouts */
static int MH_Clock(void) {
    int frames = level.framenum - live.start_frame;
    return frames > 0 ? FRAMES_TO_SECS(frames) : 0;
}

static int MH_ClockAt(int framenum) {
    int frames = framenum - live.start_frame;
    return frames > 0 ? FRAMES_TO_SECS(frames) : 0;
}

static const char *MH_TeamKey(int team) {
    return team == TEAM_A ? "a" : team == TEAM_B ? "b" : "spec";
}

static void B_Score(mh_buf_t *b) {
    B_Printf(b, "\"score\":{\"a\":%d,\"b\":%d}", teaminfo[TEAM_A].score, teaminfo[TEAM_B].score);
}

static void B_Who(mh_buf_t *b, edict_t *ent) {
    B_Printf(b, "{\"slot\":%d,\"name\":", (int)(ent - g_edicts - 1));
    B_Str(b, ent->client->pers.netname);
    B_Add(b, "}");
}

/** {slot, name, team, identity} of a player on a team */
static void B_Player(mh_buf_t *b, int slot, const char *name, int team, const char *identity) {
    B_Printf(b, "{\"slot\":%d,\"name\":", slot);
    B_Str(b, name);
    B_Printf(b, ",\"team\":\"%s\"", MH_TeamKey(team));
    if (identity && identity[0]) {
        B_Add(b, ",\"identity\":");
        B_Str(b, identity);
    }
    B_Add(b, "}");
}

static void MH_SaveLive(void) {
    char path[MH_MAX_PATH];
    FILE *f;

    MH_File(path, sizeof(path), "mh_live.txt");
    f = MH_ReplaceBegin(path);
    if (f) {
        fprintf(f, "%s\t%d\t%d\t%d\t%d\n", live.match_id, live.seq, MH_Clock(),
                teaminfo[TEAM_A].score, teaminfo[TEAM_B].score);
    }
    MH_ReplaceEnd(f, path);
}

static void MH_RemoveLive(void) {
    char path[MH_MAX_PATH];

    MH_File(path, sizeof(path), "mh_live.txt");
    remove(path);
}

/** queue an event of the running match; fields: "" or ",\"key\":value..." */
static void MH_Push(const char *type, const char *fields) {
    mh_buf_t b = {0};

    if (!live.open) {
        return;
    }
    live.seq++;
    B_Printf(&b, "{\"seq\":%d,\"t\":%d,\"type\":\"%s\"", live.seq, MH_Clock(), type);
    B_Add(&b, fields ? fields : "");
    B_Add(&b, "}");
    MH_OutboxAdd(live.match_id, live.seq, b.s, true);
    free(b.s);
    live.last_event = time(NULL);
    MH_SaveLive();
}

/* ---------------------------------------------------------------------------
 * settings
 * ------------------------------------------------------------------------- */

static void B_Settings(mh_buf_t *b) {
    unsigned powerups = (unsigned)g_powerupflags->value;
    unsigned items = (unsigned)g_itemflags->value;
    qboolean first;
    int i;
    const char *tie[] = { "none", "overtime", "sudden_death" };
    int tie_mode = (int)g_tie_mode->value;

    B_Add(b, "{");
    B_Printf(b, "\"tie_mode\":\"%s\"", tie[tie_mode >= 0 && tie_mode <= 2 ? tie_mode : 0]);
    B_Printf(b, ",\"overtime\":%d", (int)g_overtime->value);

    // flags set = removed
    B_Add(b, ",\"powerups\":[");
    for (i = 0, first = true; i < POWERUP_MAX; i++) {
        if (!(powerups & powerupvotes[i].value)) {
            if (!first) {
                B_Add(b, ",");
            }
            B_Str(b, powerupvotes[i].names[0]);
            first = false;
        }
    }
    B_Add(b, "],\"removed_weapons\":[");
    for (i = 0, first = true; i < WEAPON_MAX; i++) {
        if (items & weaponvotes[i].value) {
            if (!first) {
                B_Add(b, ",");
            }
            B_Str(b, weaponvotes[i].names[0]);
            first = false;
        }
    }
    B_Add(b, "]");

    B_Printf(b, ",\"friendly_fire\":%s", B_Bool(!DF(NO_FRIENDLY_FIRE)));
    B_Printf(b, ",\"falling_damage\":%s", B_Bool(!DF(NO_FALLING)));
    B_Printf(b, ",\"weapons_stay\":%s", B_Bool(DF(WEAPONS_STAY)));
    B_Printf(b, ",\"instant_items\":%s", B_Bool(DF(INSTANT_ITEMS)));
    B_Printf(b, ",\"quad_drop\":%s", B_Bool(DF(QUAD_DROP)));
    B_Printf(b, ",\"spawn_farthest\":%s", B_Bool(DF(SPAWN_FARTHEST)));
    B_Printf(b, ",\"force_respawn\":%s", B_Bool(DF(FORCE_RESPAWN)));
    B_Printf(b, ",\"no_armor\":%s", B_Bool(DF(NO_ARMOR)));
    B_Printf(b, ",\"no_health\":%s", B_Bool(DF(NO_HEALTH)));
    B_Printf(b, ",\"infinite_ammo\":%s", B_Bool(DF(INFINITE_AMMO)));
    B_Printf(b, ",\"respawn_time\":%d", (int)g_respawn_time->value);
    B_Printf(b, ",\"spawn_mode\":%d", (int)(TDM_Is1V1() ? g_1v1_spawn_mode->value : g_tdm_spawn_mode->value));
    B_Printf(b, ",\"fast_weapon_switch\":%s", B_Bool(g_fast_weap_switch->value != 0));
    B_Printf(b, ",\"teleporter_nofreeze\":%s", B_Bool(g_teleporter_nofreeze->value != 0));
    B_Printf(b, ",\"bugs\":%d", (int)g_bugs->value);
    B_Printf(b, ",\"armor_timer\":%s", B_Bool(g_armor_timer->value != 0));
    B_Printf(b, ",\"weapon_timer\":%s", B_Bool(g_weapon_timer->value != 0));
    B_Printf(b, ",\"timeout_limit\":%d", (int)g_timeout_limit->value);
    B_Printf(b, ",\"max_timeout\":%d", (int)g_max_timeout->value);
    B_Printf(b, ",\"max_players_per_team\":%d", (int)g_max_players_per_team->value);
    B_Add(b, "}");
}

/* ---------------------------------------------------------------------------
 * match events
 * ------------------------------------------------------------------------- */

static void MH_SnapshotTeams(void) {
    int i;
    edict_t *ent;

    for (i = 0; i < game.maxclients && i < MAX_CLIENTS; i++) {
        ent = g_edicts + 1 + i;
        live.teams[i] = (ent->inuse && ent->client) ? ent->client->pers.team : TEAM_SPEC;
        if (live.teams[i]) {
            Q_strncpy(live.names[i], ent->client->pers.netname, sizeof(live.names[i]) - 1);
        }
    }
}

/**
 * "Fight!" (TDM_BeginMatch): the match is on, tell the site everything about
 * it.
 */
void MH_MatchStarted(void) {
    mh_buf_t b = {0};
    edict_t *ent;
    qboolean first = true;

    if (!MH_Active()) {
        return;
    }
    MH_LoadOutbox();

    if (live.open) {
        // a match nobody closed (shouldn't happen)
        live.open = false;
        MH_RemoveLive();
    }

    memset(&live, 0, sizeof(live));
    live.open = true;
    Q_strncpy(live.match_id, current_matchinfo.match_id, sizeof(live.match_id) - 1);
    live.start_frame = level.framenum;
    live.last_status = tdm_match_status;
    live.last_end_frame = level.match_end_framenum;
    MH_SnapshotTeams();

    B_Add(&b, ",\"map\":");
    B_Str(&b, level.mapname);
    B_Printf(&b, ",\"mode\":%d,\"timelimit\":%d,\"settings\":", (int)g_gamemode->value,
            (int)g_match_time->value);
    B_Settings(&b);
    B_Add(&b, ",\"teams\":{\"a\":{\"name\":");
    B_Str(&b, teaminfo[TEAM_A].name);
    B_Add(&b, "},\"b\":{\"name\":");
    B_Str(&b, teaminfo[TEAM_B].name);
    B_Add(&b, "}},\"lineup\":[");
    FOREACH_CLIENT(ent) {
        if (!ent->inuse || !ent->client || !ent->client->pers.team) {
            continue;
        }
        if (!first) {
            B_Add(&b, ",");
        }
        B_Player(&b, (int)(ent - g_edicts - 1), ent->client->pers.netname,
                ent->client->pers.team, ent->client->pers.mh_identity);
        first = false;
    }
    B_Add(&b, "]");

    MH_Push("start", b.s);
    free(b.s);
    gi.dprintf("MegaHealth: match %s is live.\n", live.match_id);
}

static const char *MH_WeaponName(int mod) {
    switch (mod) {
    case MOD_BLASTER:       return "bl";
    case MOD_SHOTGUN:       return "sg";
    case MOD_SSHOTGUN:      return "ssg";
    case MOD_MACHINEGUN:    return "mg";
    case MOD_CHAINGUN:      return "cg";
    case MOD_GRENADE:
    case MOD_G_SPLASH:      return "gl";
    case MOD_ROCKET:
    case MOD_R_SPLASH:      return "rl";
    case MOD_HYPERBLASTER:  return "hb";
    case MOD_RAILGUN:       return "rg";
    case MOD_BFG_LASER:
    case MOD_BFG_BLAST:
    case MOD_BFG_EFFECT:    return "bfg";
    case MOD_HANDGRENADE:
    case MOD_HG_SPLASH:
    case MOD_HELD_GRENADE:  return "hg";
    case MOD_TELEFRAG:      return "telefrag";
    case MOD_WATER:         return "water";
    case MOD_SLIME:         return "slime";
    case MOD_LAVA:          return "lava";
    case MOD_CRUSH:         return "crush";
    case MOD_FALLING:       return "falling";
    case MOD_SUICIDE:       return "suicide";
    case MOD_EXPLOSIVE:
    case MOD_BARREL:        return "explosive";
    case MOD_TRIGGER_HURT:  return "trigger_hurt";
    case MOD_TARGET_LASER:  return "laser";
    default:                return "other";
    }
}

/**
 * Someone died (ClientObituary, after the score was updated). killer: who it
 * counted for, NULL for a suicide. mod_raw is meansOfDeath, with
 * MOD_FRIENDLY_FIRE for team kills.
 */
void MH_Frag(edict_t *victim, edict_t *killer, int mod_raw) {
    mh_buf_t b = {0};
    int mod = mod_raw & ~MOD_FRIENDLY_FIRE;
    qboolean ff = (mod_raw & MOD_FRIENDLY_FIRE) != 0;

    if (!live.open || !MH_Playing() || !victim || !victim->client) {
        return;
    }

    B_Add(&b, ",\"killer\":");
    if (killer) {
        B_Who(&b, killer);
    } else {
        B_Add(&b, "null");
    }
    B_Add(&b, ",\"victim\":");
    B_Who(&b, victim);
    B_Printf(&b, ",\"weapon\":\"%s\",\"team_kill\":%s,\"suicide\":%s,\"telefrag\":%s,",
            MH_WeaponName(mod), B_Bool(killer && ff), B_Bool(!killer),
            B_Bool(killer && mod == MOD_TELEFRAG));
    B_Score(&b);

    MH_Push("frag", b.s);
    free(b.s);
}

/** the phase a match is in, for the site */
static const char *MH_Phase(int status) {
    switch (status) {
    case MM_OVERTIME:       return "overtime";
    case MM_SUDDEN_DEATH:   return "sudden_death";
    default:                return "playing";
    }
}

/**
 * "a", "b" or "tie" for a match that was played to a result, "none" for one
 * that was cut short (aborted, restarted, shutdown, ...).
 */
const char *MH_Winner(const matchinfo_t *match, const char *status) {
    if (!match || (strcmp(status, "completed") && strcmp(status, "forfeit"))) {
        return "none";
    }
    return match->winning_team == TEAM_A ? "a" : match->winning_team == TEAM_B ? "b" : "tie";
}

/**
 * The match is over, for any reason. stats: the end of match stats JSON, or
 * NULL if there are none. Called by HTTP_PostMatchEndWithStats.
 */
void MH_MatchEnded(matchinfo_t *match, const char *status, const char *stats) {
    mh_buf_t b = {0};

    if (!live.open) {
        return;
    }
    if (match && match->match_id[0] && strcmp(match->match_id, live.match_id)) {
        gi.dprintf("MegaHealth: end of match %s while %s is live.\n", match->match_id, live.match_id);
    }

    B_Add(&b, ",\"status\":");
    B_Str(&b, status);
    B_Add(&b, ",");
    B_Score(&b);
    B_Printf(&b, ",\"winner\":\"%s\"", MH_Winner(match, status));
    if (stats && stats[0]) {
        B_Add(&b, ",\"stats\":");
        B_Add(&b, stats);
    }

    MH_Push("end", b.s);
    free(b.s);

    live.open = false;
    MH_RemoveLive();
    gi.dprintf("MegaHealth: match %s ended (%s).\n", live.match_id, status);
}

/**
 * Every frame while a match is live: report what changed (timeouts,
 * overtime, timelimit votes, players joining / leaving) and send a tick when
 * nothing else did.
 */
static void MH_WatchMatch(void) {
    mh_buf_t b = {0};
    int cur = tdm_match_status;
    int prev = live.last_status;
    qboolean entered_ot = false;
    edict_t *ent;
    int i, team;

    if (!MH_Playing()) {
        // left the match without an end: nothing reported it (safety net)
        MH_MatchEnded(NULL, "aborted", NULL);
        return;
    }

    if (cur != prev) {
        if (cur == MM_TIMEOUT) {
            teamplayer_t *by = level.tdm_timeout_caller;
            int left = level.timeout_end_framenum
                    ? FRAMES_TO_SECS(level.timeout_end_framenum - level.realframenum) : 0;

            B_Add(&b, ",\"by\":");
            if (by) {
                // slot only while the caller is still connected
                B_Add(&b, "{");
                if (by->client) {
                    B_Printf(&b, "\"slot\":%d,", (int)(by->client - g_edicts - 1));
                }
                B_Add(&b, "\"name\":");
                B_Str(&b, by->name);
                B_Add(&b, "}");
            } else {
                B_Add(&b, "null");
            }
            B_Printf(&b, ",\"length\":%d", left > 0 ? left : 0);
            MH_Push("timeout", b.s);
        } else if (prev == MM_TIMEOUT) {
            B_Printf(&b, ",\"phase\":\"%s\"", MH_Phase(cur));
            MH_Push("resume", b.s);
        } else if (cur == MM_OVERTIME) {
            entered_ot = true;
            live.last_timelimit = (int)g_match_time->value;
            B_Printf(&b, ",\"added\":%d,\"ends_at\":%d,", (int)g_overtime->value,
                    MH_ClockAt(level.match_end_framenum));
            B_Score(&b);
            MH_Push("overtime", b.s);
        } else if (cur == MM_SUDDEN_DEATH) {
            B_Add(&b, ",");
            B_Score(&b);
            MH_Push("sudden_death", b.s);
        }
        live.last_status = cur;
        b.len = 0;
    }

    // timelimit vote (also ends overtime / sudden death when extended)
    if (level.match_end_framenum != live.last_end_frame) {
        if (!entered_ot && cur == MM_OVERTIME
                && (int)g_match_time->value == live.last_timelimit) {
            // still tied after the overtime: one more, the status stays the same
            B_Printf(&b, ",\"added\":%d,\"ends_at\":%d,", (int)g_overtime->value,
                    MH_ClockAt(level.match_end_framenum));
            B_Score(&b);
            MH_Push("overtime", b.s);
            b.len = 0;
        } else if (!entered_ot) {
            B_Printf(&b, ",\"timelimit\":%d,\"ends_at\":%d",
                    (int)g_match_time->value, MH_ClockAt(level.match_end_framenum));
            // a timeout goes on, "resume" tells the phase after it
            if (cur != MM_TIMEOUT) {
                B_Printf(&b, ",\"phase\":\"%s\"", MH_Phase(cur));
            }
            MH_Push("timelimit", b.s);
            b.len = 0;
        }
        live.last_end_frame = level.match_end_framenum;
    }

    // subs, drops, rejoins
    for (i = 0; i < game.maxclients && i < MAX_CLIENTS; i++) {
        ent = g_edicts + 1 + i;
        team = (ent->inuse && ent->client) ? ent->client->pers.team : TEAM_SPEC;
        if (team == live.teams[i]) {
            continue;
        }
        if (live.teams[i]) {
            B_Add(&b, ",\"player\":");
            B_Player(&b, i, live.names[i], live.teams[i], NULL);
            MH_Push("leave", b.s);
            b.len = 0;
        }
        if (team) {
            Q_strncpy(live.names[i], ent->client->pers.netname, sizeof(live.names[i]) - 1);
            B_Add(&b, ",\"player\":");
            B_Player(&b, i, ent->client->pers.netname, team, ent->client->pers.mh_identity);
            MH_Push("join", b.s);
            b.len = 0;
        }
        live.teams[i] = team;
    }

    if (time(NULL) - live.last_event >= MH_TICK_SECS) {
        B_Add(&b, ",");
        B_Score(&b);
        MH_Push("tick", b.s);
    }
    free(b.s);
}

/* ---------------------------------------------------------------------------
 * sending
 * ------------------------------------------------------------------------- */

/** {"match_id":..,"events":[..]} of the first events of one match; *n = how many */
static char *MH_BuildBatch(int *n) {
    mh_buf_t b = {0};
    int i, max = MH_BATCH_EVENTS;

    if (outbox_suspects) {
        max = outbox_suspects > 1 ? outbox_suspects / 2 : 1;
    }

    B_Add(&b, "{\"match_id\":");
    B_Str(&b, outbox[0].match_id);
    B_Add(&b, ",\"events\":[");
    for (i = 0; i < outbox_count && i < max; i++) {
        if (strcmp(outbox[i].match_id, outbox[0].match_id)) {
            break;
        }
        if (i && b.len + strlen(outbox[i].json) > MH_BATCH_BYTES) {
            break;
        }
        if (i) {
            B_Add(&b, ",");
        }
        B_Add(&b, outbox[i].json);
    }
    B_Add(&b, "]}");
    *n = i;
    return b.s;
}

/**
 * The site can't read a batch (HTTP 400 / 413) and resending it won't help.
 * Usually only one event in it is bad: halve the batch until that one is
 * alone, so the others still get there. An end event is tried again without
 * its stats (the match must get its end), anything else is dropped.
 */
static void MH_BatchRejected(int code, int sent) {
    mh_event_t *e = &outbox[0];
    char *stats;

    if (sent > 1) {
        outbox_suspects = sent;
        return;
    }
    outbox_suspects = 0;

    // MH_MatchEnded puts the stats last; quotes inside strings are escaped, so
    // this can't match a name
    stats = strstr(e->json, ",\"stats\":");
    if (stats) {
        gi.dprintf("MegaHealth: stats of match %s rejected (HTTP %d), sending its end without them.\n",
                e->match_id, code);
        strcpy(stats, "}");
        MH_OutboxSave();
        outbox_suspects = 1;
        return;
    }
    gi.dprintf("MegaHealth: event %d of match %s rejected (HTTP %d), dropped.\n",
            e->seq, e->match_id, code);
    MH_OutboxDrop(1);
}

/**
 * The site answered a batch of the first `sent` events. Returns false if they
 * have to wait: site / network down, bad key, rate limited.
 */
static qboolean MH_BatchAnswered(int code, int sent) {
    char match_id[32];
    int i;

    if (code == 200) {
        outbox_suspects = outbox_suspects > sent ? outbox_suspects - sent : 0;
        MH_OutboxDrop(sent);
        return true;
    }

    if (code == 409) {
        // the site doesn't know this match and these events can't start it:
        // its start is gone for good
        Q_strncpy(match_id, outbox[0].match_id, sizeof(match_id) - 1);
        for (i = 0; i < outbox_count && !strcmp(outbox[i].match_id, match_id); i++) {
        }
        gi.dprintf("MegaHealth: site doesn't know match %s, %d event(s) dropped.\n", match_id, i);
        outbox_suspects = 0;
        MH_OutboxDrop(i);
        return true;
    }

    if (code == 400 || code == 413) {
        MH_BatchRejected(code, sent);
        return true;
    }
    return false;
}

static void MH_BatchSent(edict_t *unused, int code, const char *body, size_t len, int sent) {
    (void)unused; (void)body; (void)len;
    outbox_busy = false;
    if (!outbox_count) {
        return;
    }

    if (MH_BatchAnswered(code, sent)) {
        outbox_fails = 0;
        return;
    }

    // keep them, try later
    outbox_fails++;
    outbox_next_send = time(NULL) + (outbox_fails < 30 ? 2 * outbox_fails : 60);
    if (outbox_fails == 1 || outbox_fails % 30 == 0) {
        gi.dprintf("MegaHealth: sending match events failed (HTTP %d), %d waiting.\n",
                code, outbox_count);
    }
}

static void MH_SendOutbox(void) {
    time_t now;
    char *json;
    int n;

    if (outbox_busy || !outbox_count) {
        return;
    }
    now = time(NULL);
    if (now < outbox_next_send) {
        return;
    }

    json = MH_BuildBatch(&n);
    if (HTTP_ApiPost(mh_api_url->string, "/match/event", mh_api_key->string, json,
            NULL, MH_BatchSent, n)) {
        outbox_busy = true;
        outbox_next_send = now + MH_SEND_EVERY;
    } else {
        outbox_next_send = now + 5;
    }
    free(json);
}

/* ---------------------------------------------------------------------------
 * startup / shutdown
 * ------------------------------------------------------------------------- */

/**
 * mh_live.txt is still there: the server died while that match was running.
 * End it as "crashed" with the last known clock and score. The seq jumps
 * ahead: events written to the site may be newer than the file.
 */
static void MH_RecoverCrashedMatch(void) {
    char path[MH_MAX_PATH];
    char match_id[32], json[256];
    int seq, clock, a, b;
    FILE *f;

    MH_File(path, sizeof(path), "mh_live.txt");
    f = fopen(path, "r");
    if (!f) {
        return;
    }
    if (fscanf(f, "%31[^\t]\t%d\t%d\t%d\t%d", match_id, &seq, &clock, &a, &b) == 5) {
        seq += MH_CRASH_SEQ_GAP;
        Com_sprintf(json, sizeof(json),
                "{\"seq\":%d,\"t\":%d,\"type\":\"end\",\"status\":\"crashed\","
                "\"score\":{\"a\":%d,\"b\":%d},\"winner\":\"none\"}", seq, clock, a, b);
        MH_OutboxAdd(match_id, seq, json, true);
        gi.dprintf("MegaHealth: match %s was cut off by a crash, reporting it.\n", match_id);
    }
    fclose(f);
    remove(path);
}

/** Load the outbox left by the last run (once per process). */
void MH_LoadOutbox(void) {
    char path[MH_MAX_PATH];
    char *line, *tab1, *tab2, *nl;
    FILE *f;
    int n = 0;

    if (outbox_loaded) {
        return;
    }
    outbox_loaded = true;

    MH_File(path, sizeof(path), "mh_outbox.txt");
    f = fopen(path, "r");
    if (f) {
        line = malloc(MH_LINE_MAX);
        while (line && fgets(line, MH_LINE_MAX, f)) {
            nl = strchr(line, '\n');
            if (!nl) {
                outbox_unsaved = true;  // cut off line: don't append to it
                continue;
            }
            *nl = '\0';
            tab1 = strchr(line, '\t');
            tab2 = tab1 ? strchr(tab1 + 1, '\t') : NULL;
            if (!tab1 || !tab2 || tab2[1] != '{') {
                continue;
            }
            *tab1 = *tab2 = '\0';
            MH_OutboxAdd(line, atoi(tab1 + 1), tab2 + 1, false);
            n++;
        }
        free(line);
        fclose(f);
    }
    MH_RecoverCrashedMatch();
    if (outbox_unsaved) {
        MH_OutboxSave();
    }
    if (n) {
        gi.dprintf("MegaHealth: %d match event(s) from the last run to send.\n", n);
    }
}

/** every frame (MH_RunFrame) */
void MH_LiveFrame(void) {
    if (live.open) {
        MH_WatchMatch();
    }
    MH_SendOutbox();
}

/**
 * The game is shutting down (quit, killserver): a running match was just
 * ended as "shutdown". Try to deliver what is waiting right now, a few
 * seconds at most; the rest stays in the outbox for the next start.
 */
void MH_Shutdown(void) {
    time_t give_up = time(NULL) + 3;
    char *json;
    int n, code;

    if (!MH_Active()) {
        return;
    }
    while (outbox_count && time(NULL) < give_up) {
        json = MH_BuildBatch(&n);
        code = HTTP_ApiPostSync(mh_api_url->string, "/match/event", mh_api_key->string, json, 2);
        free(json);
        if (!MH_BatchAnswered(code, n)) {
            break;
        }
    }
    if (outbox_count) {
        gi.dprintf("MegaHealth: %d match event(s) left for the next start.\n", outbox_count);
    }
}
