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

#ifndef G_ANTILAG_H
#define G_ANTILAG_H

// Enough history for the largest rewind: 60 fps x (max ping + interp)
#define ANTILAG_SAMPLES     64

typedef struct {
    vec3_t      origin;
    vec3_t      mins;
    vec3_t      maxs;
    int         framenum;   // level.realframenum when recorded
    qboolean    valid;      // alive and solid at that moment
} antilag_sample_t;

typedef struct {
    antilag_sample_t    samples[ANTILAG_SAMPLES];

    unsigned    cmd_time;   // Sys_Milliseconds() of the last usercmd, 0 = none

    // while rewound for a shot
    qboolean    rewound;
    vec3_t      saved_origin;
    vec3_t      saved_mins;
    vec3_t      saved_maxs;
    int         saved_linkcount;

    // for g_antilag_debug
    float       moved;      // distance the last rewind put them back, -1 = not
    int         log_hits;   // bullets or pellets of this shot that hit them
    float       log_moved;  // moved when the first of those hit
    qboolean    log_cover;  // the shooter couldn't really see them by then
} antilag_t;

void G_AntilagRecord(void);
void G_AntilagCommand(edict_t *ent);
void G_AntilagAskRate(edict_t *ent);
void G_AntilagRate_f(edict_t *ent);
void G_AntilagClear(edict_t *ent);
void G_AntilagRewind(edict_t *shooter);
void G_AntilagRestore(void);
void G_AntilagLogHit(edict_t *shooter, edict_t *victim);
void G_AntilagLogShot(edict_t *shooter, int mod);

#endif // G_ANTILAG_H
