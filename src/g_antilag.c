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
 * interpolating between snapshots, plus half the ping for the shot to come
 * back. So they have to lead their shots by a whole ping or more.
 *
 * Every server frame we record where each player is. When someone fires a
 * hitscan weapon, the other players are put back to where the shooter saw
 * them, the shot is traced, and everyone is put back where they really are.
 * All of this happens inside one frame, nobody sees the rewind.
 *
 * g_antilag_maxping caps how far back we go, so a very high ping (or a faked
 * one) can't shoot people long after they took cover.
 */

#include "g_local.h"

// a player moving further than this between two frames teleported or was
// moved by something; don't draw a line between those positions
#define ANTILAG_MAX_STEP    128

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
 * Put every other live player back to where the shooter saw them.
 */
void G_AntilagRewind(edict_t *shooter) {
    edict_t *ent;
    gclient_t *cl;
    antilag_t *al;
    antilag_sample_t *a, *b;
    float ping, back, target, frac;
    int i, latest, frame;
    vec3_t step;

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

    // how many frames back the shooter's view of the others is
    back = (ping + g_antilag_interp->value) / (1000.0f * FRAMETIME);
    if (back <= 0) {
        return;
    }

    // the newest sample is the last snapshot sent
    latest = level.realframenum - 1;
    target = latest - back;
    frame = (int) floorf(target);
    frac = target - frame;

    // never go further back than the history reaches
    if (latest - frame >= ANTILAG_SAMPLES - 1) {
        return;
    }

    for (i = 0; i < game.maxclients; i++) {
        ent = g_edicts + 1 + i;
        if (ent == shooter || !ent->inuse || !(cl = ent->client)) {
            continue;
        }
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

        VectorCopy(ent->s.origin, al->rewound_origin);
        VectorCopy(ent->mins, al->rewound_mins);
        VectorCopy(ent->maxs, al->rewound_maxs);
        al->rewound = true;

        gi.linkentity(ent);
    }
}

/**
 * Put everyone back where they really are.
 *
 * The shot was applied while they were rewound, so it may have killed or
 * gibbed someone, which can change their box or move them. Keep whatever the
 * shot did on top of the real position instead of overwriting it.
 */
void G_AntilagRestore(void) {
    edict_t *ent;
    antilag_t *al;
    vec3_t moved;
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

        VectorSubtract(ent->s.origin, al->rewound_origin, moved);
        VectorAdd(al->saved_origin, moved, ent->s.origin);

        if (VectorCompare(ent->mins, al->rewound_mins)
                && VectorCompare(ent->maxs, al->rewound_maxs)) {
            VectorCopy(al->saved_mins, ent->mins);
            VectorCopy(al->saved_maxs, ent->maxs);
        }

        gi.linkentity(ent);

        // the rewind and the restore each bumped linkcount; undo that so
        // anyone standing on this player doesn't lose their footing
        ent->linkcount = al->saved_linkcount;
    }
}
