# TODO

## Antilag (hitscan weapons)

Lag compensation for the shotgun, machinegun, super shotgun, chaingun and
railgun (`g_antilag`, see README). Projectiles are not compensated.

- [ ] Rewinds about 35 ms too far on average at sv_fps 10: shots arrive
      between server frames, but the rewind counts from the start of the last
      one. Give each history sample a real timestamp and rewind to
      `now - ping - g_antilag_interp` in milliseconds.
- [ ] Try it in a real match with several players and adjust
      `g_antilag_maxping` / `g_antilag_interp` if needed.

## sv_fps 40

A higher server frame rate cuts the delay for everyone, on top of ping. At
100 ping, from typing a chat line to seeing it went from about 200 ms at
sv_fps 10 to about 110 ms at sv_fps 40. Later, after antilag:

- [ ] Needs a Q2PRO client built with variable FPS support. Clients without it
      still get 10 updates a second at sv_fps 40.
- [ ] Q2PRO rounds `cl_maxfps` to 1000 / whole milliseconds (120 becomes 125,
      max 125). At sv_fps 40, 125 gives 3.125 moves per server frame, a slight
      unevenness in how others see you move. Check that it doesn't show in play.
- [ ] Test antilag at sv_fps 40.
- [x] Make falling damage and landing effects the same at any sv_fps.
