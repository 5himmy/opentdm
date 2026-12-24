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

/*
 * Lag compensation for hitscan weapons.
 *
 * A player with a high ping sees the others where they were a while ago: half
 * the ping for the snapshot to reach them, plus the time their client spends
 * interpolating between snapshots (one update), plus half the ping for the
 * shot to come back. So they have to lead their shots by a whole ping or more.
 *
 * Every server frame we record where each player is. When someone fires a
 * hitscan weapon, the other players are put back to where the shooter saw
 * them, the shot is traced, and everyone is put back where they really are
 * before any damage is done, so whatever a kill drops lands where the victim
 * really was. All of this happens inside one frame, nobody sees the rewind.
 *
 * g_antilag_maxping caps how far back we go, so a very high ping (or a faked
 * one) can't shoot people long after they took cover.
 */

#include "g_local.h"

// a player moving further than this between two frames teleported or was
// moved by something; don't draw a line between those positions
#define ANTILAG_MAX_STEP    128

// Weapons keep firing with the last command when a client stops sending. Count
// at most this much of its age (ms), enough for a lost packet or two, or a
// frozen client would go on hitting the others where they were when it froze.
#define ANTILAG_MAX_CMD_AGE 100

// when each recorded frame was sent, the same for every player
static struct {
    int         framenum;
    unsigned    time;       // Sys_Milliseconds()
} antilag_frames[ANTILAG_SAMPLES];

// what the last rewind did, for g_antilag_debug
static struct {
    qboolean    rewound;
    int         ping;       // the shooter's, before g_antilag_maxping
    int         interp;
    int         cmd_age;
    int         back;       // how old the positions shot at were, all told
} antilag_shot;

static antilag_sample_t *Antilag_Sample(gclient_t *client, int framenum) {
    antilag_sample_t *s;

    if (framenum < 0) {
        return NULL;
    }

    s = &client->antilag.samples[framenum % ANTILAG_SAMPLES];
    if (s->framenum != framenum || !s->valid) {
        return NULL;
    }

    return s;
}

/**
 * Remember where every player is. Called once per server frame, right before
 * the snapshots are built, so the history matches what clients are sent.
 */
void G_AntilagRecord(void) {
    edict_t *ent;
    antilag_sample_t *s;
    int i;

    antilag_frames[level.realframenum % ANTILAG_SAMPLES].framenum =
            level.realframenum;
    antilag_frames[level.realframenum % ANTILAG_SAMPLES].time =
            Sys_Milliseconds();

    for (i = 0; i < game.maxclients; i++) {
        ent = g_edicts + 1 + i;
        if (!ent->inuse || !ent->client) {
            continue;
        }

        s = &ent->client->antilag.samples[level.realframenum % ANTILAG_SAMPLES];
        s->framenum = level.realframenum;
        s->valid = (ent->solid != SOLID_NOT && !ent->deadflag
                && ent->health > 0);
        VectorCopy(ent->s.origin, s->origin);
        VectorCopy(ent->mins, s->mins);
        VectorCopy(ent->maxs, s->maxs);
    }
}

/**
 * A usercmd just arrived from this player. Weapons can fire later, at the
 * start of the next server frame, but they still use the aim of this command.
 */
void G_AntilagCommand(edict_t *ent) {
    ent->client->antilag.cmd_time = Sys_Milliseconds();
}

/**
 * Ask a client how many updates per second it gets. Only clients that support
 * a variable server fps have cl_updaterate; the others answer with nothing.
 */
void G_AntilagAskRate(edict_t *ent) {
    if (ent->client->pers.mvdclient) {
        return;
    }
    G_StuffCmd(ent, "cmd antilag_rate $cl_updaterate\n");
}

/**
 * The answer to G_AntilagAskRate. Works out the real rate the way q2pro does:
 * 0 is the full server rate, anything else ends up at a rate that divides it.
 */
void G_AntilagRate_f(edict_t *ent) {
    int server_div, div, a, b, t;

    if (gi.argc() < 2 || !gi.argv(1)[0]) {
        ent->client->pers.update_fps = 10;
        return;
    }

    server_div = SERVER_FPS / 10;
    div = atoi(gi.argv(1)) / 10;
    if (!atoi(gi.argv(1))) {
        div = server_div;
    }
    if (div < 1) {
        div = 1;
    } else if (div > 6) {
        div = 6;
    }

    // greatest common divisor
    for (a = server_div, b = div; b; a = b, b = t) {
        t = a % b;
    }
    ent->client->pers.update_fps = a * 10;
}

/**
 * How far behind the latest snapshot this client draws the others, in ms.
 */
static float Antilag_Interp(gclient_t *client) {
    if (g_antilag_interp->value >= 0) {
        return g_antilag_interp->value;
    }

    // clients that haven't answered get the classic 10 updates a second
    return 1000.0f / (client->pers.update_fps ? client->pers.update_fps : 10);
}

/**
 * Forget the history of a player, e.g. after a teleport, so nobody is shot
 * at a spot they never walked through. (Respawning clears it too, as the
 * whole client is reset.)
 */
void G_AntilagClear(edict_t *ent) {
    if (!ent->client) {
        return;
    }
    memset(ent->client->antilag.samples, 0,
            sizeof(ent->client->antilag.samples));
}

/**
 * Find the two recorded frames around the moment TARGET (Sys_Milliseconds)
 * and how far between them it is. Returns false if the history doesn't reach
 * that far back.
 */
static qboolean Antilag_FindFrames(unsigned target, int *frame, float *frac) {
    int k, f, latest;
    unsigned ta, tb;

    // the newest record is the last snapshot sent
    latest = level.realframenum - 1;

    for (k = 0; k < ANTILAG_SAMPLES - 1; k++) {
        f = latest - k;
        if (f < 0 || antilag_frames[f % ANTILAG_SAMPLES].framenum != f) {
            return false;
        }

        ta = antilag_frames[f % ANTILAG_SAMPLES].time;
        if ((int) (target - ta) < 0) {
            continue;   // recorded after the target, go further back
        }

        if (k == 0) {
            // the shooter can't have seen anything newer than the last
            // snapshot; stay there
            *frame = f - 1;
            *frac = 1;
            return true;
        }

        tb = antilag_frames[(f + 1) % ANTILAG_SAMPLES].time;
        *frame = f;
        *frac = (tb != ta) ? (float) (target - ta) / (float) (tb - ta) : 0;
        return true;
    }

    return false;
}

/**
 * Put every other live player back to where the shooter saw them.
 *
 * Commands arrive between server frames, so the rewind is measured in real
 * time from when the shooter's last one came in, not from the last frame:
 * they aimed at the others as they were ping + interp milliseconds before.
 */
void G_AntilagRewind(edict_t *shooter) {
    edict_t *ent;
    gclient_t *cl;
    antilag_t *al;
    antilag_sample_t *a, *b;
    float ping, back, frac;
    int i, frame;
    unsigned now, cmd_time, ta, tb;
    vec3_t step;

    antilag_shot.rewound = false;

    if (!g_antilag->value || !shooter->client) {
        return;
    }

    ping = shooter->client->ping;
    if (ping > g_antilag_maxping->value) {
        ping = g_antilag_maxping->value;
    }
    if (ping < 0) {
        ping = 0;
    }

    back = ping + Antilag_Interp(shooter->client);
    if (back <= 0) {
        return;
    }

    now = Sys_Milliseconds();
    cmd_time = shooter->client->antilag.cmd_time;
    if (!cmd_time) {
        cmd_time = now;
    } else if (now - cmd_time > ANTILAG_MAX_CMD_AGE) {
        cmd_time = now - ANTILAG_MAX_CMD_AGE;
    }

    if (!Antilag_FindFrames(cmd_time - (unsigned) back, &frame, &frac)) {
        return;
    }

    ta = antilag_frames[frame % ANTILAG_SAMPLES].time;
    tb = antilag_frames[(frame + 1) % ANTILAG_SAMPLES].time;
    antilag_shot.rewound = true;
    antilag_shot.ping = shooter->client->ping;
    antilag_shot.interp = (int) Antilag_Interp(shooter->client);
    antilag_shot.cmd_age = (int) (now - cmd_time);
    antilag_shot.back = (int) (now - ta) - (int) (frac * (tb - ta));

    for (i = 0; i < game.maxclients; i++) {
        ent = g_edicts + 1 + i;
        if (ent == shooter || !ent->inuse || !(cl = ent->client)) {
            continue;
        }
        cl->antilag.moved = -1;
        if (ent->solid == SOLID_NOT || ent->deadflag || ent->health <= 0) {
            continue;
        }

        a = Antilag_Sample(cl, frame);
        b = Antilag_Sample(cl, frame + 1);
        if (!a || !b) {
            continue;   // not alive or not around back then, leave them be
        }

        VectorSubtract(b->origin, a->origin, step);
        if (VectorLength(step) > ANTILAG_MAX_STEP) {
            continue;
        }

        al = &cl->antilag;
        VectorCopy(ent->s.origin, al->saved_origin);
        VectorCopy(ent->mins, al->saved_mins);
        VectorCopy(ent->maxs, al->saved_maxs);
        al->saved_linkcount = ent->linkcount;

        VectorMA(a->origin, frac, step, ent->s.origin);
        if (frac < 0.5f) {
            VectorCopy(a->mins, ent->mins);
            VectorCopy(a->maxs, ent->maxs);
        } else {
            VectorCopy(b->mins, ent->mins);
            VectorCopy(b->maxs, ent->maxs);
        }

        al->rewound = true;
        VectorSubtract(ent->s.origin, al->saved_origin, step);
        al->moved = VectorLength(step);

        gi.linkentity(ent);
    }
}

/**
 * Put everyone back where they really are. Call this before doing damage: only
 * traces may happen while the players are rewound.
 */
void G_AntilagRestore(void) {
    edict_t *ent;
    antilag_t *al;
    int i;

    for (i = 0; i < game.maxclients; i++) {
        ent = g_edicts + 1 + i;
        if (!ent->inuse || !ent->client) {
            continue;
        }

        al = &ent->client->antilag;
        if (!al->rewound) {
            continue;
        }
        al->rewound = false;

        VectorCopy(al->saved_origin, ent->s.origin);
        VectorCopy(al->saved_mins, ent->mins);
        VectorCopy(al->saved_maxs, ent->maxs);

        gi.linkentity(ent);

        // the rewind and the restore each bumped linkcount; undo that so
        // anyone standing on this player doesn't lose their footing
        ent->linkcount = al->saved_linkcount;
    }
}

/**
 * Whether the world hides all of the victim from the shooter's eyes, going by
 * where both really are. Looks at the middle, the top, the bottom and both
 * sides, so a sliver showing past a corner can still count as cover.
 */
static qboolean Antilag_InCover(edict_t *shooter, edict_t *victim) {
    static const float spots[5][2] = {  // sideways, up (-1 to 1)
        {0, 0}, {0, 0.9f}, {0, -0.9f}, {-0.9f, 0}, {0.9f, 0}
    };
    vec3_t eye, mid, dir, right, end;
    trace_t tr;
    int i;

    VectorCopy(shooter->s.origin, eye);
    eye[2] += shooter->viewheight;

    VectorAdd(victim->mins, victim->maxs, mid);
    VectorMA(victim->s.origin, 0.5f, mid, mid);

    VectorSubtract(mid, eye, dir);
    VectorSet(right, dir[1], -dir[0], 0);
    VectorNormalize(right);

    for (i = 0; i < 5; i++) {
        VectorMA(mid, spots[i][0] * victim->maxs[0], right, end);
        end[2] += spots[i][1] * 0.5f * (victim->maxs[2] - victim->mins[2]);

        // players aren't in MASK_SOLID, only the world, doors and such
        tr = gi.trace(eye, NULL, NULL, end, shooter, MASK_SOLID);
        if (tr.fraction == 1.0f) {
            return false;
        }
    }

    return true;
}

/**
 * A bullet, pellet or rail is about to hurt someone. Call this after
 * G_AntilagRestore and before the damage; G_AntilagLogShot prints it.
 */
void G_AntilagLogHit(edict_t *shooter, edict_t *victim) {
    antilag_t *al;

    if (!g_antilag_debug->value || !shooter->client || !victim->client
            || victim->deadflag) {
        return;
    }

    al = &victim->client->antilag;
    if (!al->log_hits++) {
        al->log_moved = antilag_shot.rewound ? al->moved : -1;
        al->log_cover = Antilag_InCover(shooter, victim);
    }
}

static const char *Antilag_WeaponName(int mod) {
    switch (mod) {
    case MOD_SHOTGUN:
        return "shotgun";
    case MOD_SSHOTGUN:
        return "super shotgun";
    case MOD_MACHINEGUN:
        return "machinegun";
    case MOD_CHAINGUN:
        return "chaingun";
    case MOD_RAILGUN:
        return "railgun";
    }
    return "hitscan";
}

/**
 * All of a shot has been fired. With g_antilag_debug, print who it hit and
 * how far everyone was rewound for it to the server console.
 */
void G_AntilagLogShot(edict_t *shooter, int mod) {
    char rewind[128];
    const char *name, *weapon;
    edict_t *ent;
    antilag_t *al;
    qboolean hit = false;
    int i;

    if (!g_antilag_debug->value || !shooter->client) {
        return;
    }

    name = shooter->client->pers.netname;
    weapon = Antilag_WeaponName(mod);

    if (antilag_shot.rewound) {
        Com_sprintf(rewind, sizeof(rewind),
                "rewound %d ms (ping %d%s, interp %d, cmd age %d)",
                antilag_shot.back, antilag_shot.ping,
                antilag_shot.ping > g_antilag_maxping->value ? " capped" : "",
                antilag_shot.interp, antilag_shot.cmd_age);
    } else {
        Com_sprintf(rewind, sizeof(rewind), "no rewind (ping %d)",
                shooter->client->ping);
    }

    for (i = 0; i < game.maxclients; i++) {
        ent = g_edicts + 1 + i;
        if (!ent->inuse || !ent->client || !ent->client->antilag.log_hits) {
            continue;
        }

        al = &ent->client->antilag;
        gi.dprintf("antilag: %s hit %s, %s x%d, %s, ", name,
                ent->client->pers.netname, weapon, al->log_hits, rewind);
        if (al->log_moved >= 0) {
            gi.dprintf("target moved back %.0f units", al->log_moved);
        } else {
            gi.dprintf("target not moved");
        }
        gi.dprintf("%s\n", al->log_cover ? ", IN COVER" : "");

        al->log_hits = 0;
        hit = true;
    }

    if (!hit && g_antilag_debug->value >= 2) {
        gi.dprintf("antilag: %s missed, %s, %s\n", name, weapon, rewind);
    }
}
