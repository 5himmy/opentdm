# Running a MegaHealth server

MegaHealth servers run [q2pro](https://github.com/skullernet/q2pro) (`q2proded`) with
this OpenTDM as the game library. Registered nicks are protected on your server,
players identify with a one-time code, and matches go to the site with live scores,
stats and demos.

You need a Linux server (x86_64, or arm64 like a Raspberry Pi), `q2proded`, and the
Quake II game data (`baseq2/pak0.pak` and the maps).

## 1. Register the server

1. Sign in on the MegaHealth site and ask an admin for the **server owner** role:
   only server owners (and admins) can register servers.
2. Open **Servers**, fill in the name and `host:port`, click **Register server**.
3. Copy the API key and the config snippet. The key is shown **only once**; if you
   lose it, click **New key** (the old one stops working).
4. Wait for an admin to approve the server. Until then the API answers `403` and
   nothing happens in game.
5. Optional, for a server with a fixed address: **Edit IPs** next to your server on
   the **Servers** page. The key then works only from those IPs, so a stolen key is
   worth nothing elsewhere. Enter the address the server reaches the site from: the
   page shows where the last request came from. If the server can use both IPv4 and
   IPv6, enter both (IPv6 best as a range, `2001:db8::/64`). Leave it empty when
   your address changes: from any other IP the API answers `403`, as with a wrong
   key, and the page shows the refused address.

## 2. Install the mod

You need git, gcc and make (`apt install git gcc make`), on arm64 also `pkg-config` and
`libcurl4-openssl-dev`. `Q2DIR` is the folder that has `baseq2/`:

```sh
git clone --depth 1 https://github.com/5himmy/opentdm && cd opentdm
make install Q2DIR=~/quake2
```

That makes `opentdm/gamex86_64.so` (`gamearm64.so`) and an `opentdm/server.cfg` there.

**Updating:** your `server.cfg` stays as it is. Restart the server afterwards.

```sh
git pull && make install Q2DIR=~/quake2
```

### q2proded

If you don't have it yet (needs gcc, meson, ninja and zlib; no client libraries):

```sh
git clone https://github.com/skullernet/q2pro && cd q2pro
meson setup build -Dlibcurl=disabled -Dsdl2=disabled -Dopenal=disabled \
  -Dlibpng=disabled -Dlibjpeg=disabled -Dx11=disabled -Dwayland=disabled
meson compile -C build q2proded
```

## 3. Configure (`opentdm/server.cfg`)

Put the three lines the site showed you into `server.cfg`:

```
set mh_api_url  "https://<megahealth-site>/api/game/v1"
set mh_api_key  "mh_..."                     // keep secret, never serverinfo
set mh_site_url "https://<megahealth-site>/me"
set sv_mvd_enable 1                          // MVD recording (required for match demos)
```

Start it in the folder that has `baseq2/` and `opentdm/`:

```sh
./q2proded +set basedir . +set homedir . +set game opentdm +exec server.cfg +map q2dm1
```

`homedir` matters: q2pro loads the mod from there, not from `basedir`. Demos and the
mod's own files are written there too.

The console shows the site's address (`Resolving MegaHealth API server ...`). Join and
type `mhstatus`: it says whether your name is registered. `unknown (API unreachable)`
means the site or the key is the problem, the console says which: `HTTP 401` is a
wrong key, `HTTP 403` a server that isn't approved yet.

| cvar | default | |
|---|---|---|
| `mh_enabled` | `1` | master switch |
| `mh_api_url` | empty | API base URL, no trailing slash. Empty = disabled |
| `mh_api_key` | empty | your server key. Empty = disabled |
| `mh_site_url` | empty | shown to players telling them where to enter their code |
| `mh_chat_verified_only` | `1` | only identified players can chat (`say`, `say_team`, `talk`); admins always can |
| `mh_teams_verified_only` | `1` | only identified players can join a team (menu, `team`, `accept`, being picked); admins always can. Nobody on a team can change their name from the countdown to the end of the match |
| `mh_rejoin_secs` | `300` | an identified player who drops out of a match doesn't have to identify again when they are back this soon, with the same address, nick and join code (`0` = always identify) |
| `mh_rejoin_extra` | `120` | 1v1: how much longer the match waits, once, for a player who is back but has to identify first |
| `mh_demo_upload` | `1` | record every match (forces `g_record_mvd 1`, uncompressed `.mvd2`) and upload the demo to the site |
| `mh_demo_upload_kbps` | `256` | upload speed cap in KiB/s, so uploads never hurt pings (`0` = no cap) |
| `mh_demo_keep` | `1` | keep the local demo file after it was uploaded |
| `g_http_enabled` | `1` | all HTTP features (also needed by MegaHealth) |
| `g_http_debug` | `0` | log every request / response |

The address of the API host is looked up ahead of time, so DNS never stalls a
running match: when the first map loads, then once a day, and every few minutes
while the site can't be reached (at a map change, after a match, or when nobody is
on the server).

Match demos: `sv_mvd_enable` is latched, so set it in `server.cfg` before the first
map (or on the command line). When a match ends the mod uploads its `.mvd2`
to the site, one at a time and speed capped. Pending uploads are kept in
`<game>/demos/mh_uploads.txt` and retried after a restart; while the site is down
they wait. If the server dies in the middle of a match, the next start repairs the
demo of that match and uploads it too (the last seconds can be missing);
`<game>/demos/mh_recording.txt` says which one it is.

Live matches: every match is shown on the site while it is played (settings,
teams, clock, score, frags) and always gets an end, also when the server quits
or crashes. Events wait in `<game>/mh_outbox.txt` until the site has them
(resent after a restart); `<game>/mh_live.txt` exists while a match runs, and
if it is still there at startup the match is reported as crashed. Don't delete
these files. A live match the site hears nothing from for 5 minutes is closed
there as "server down".

## What players see

- Name registered by someone else and not identified → shown as `Name[FAKE]`
  (the name is masked by the server, the player's own config is not touched),
  plus a 6 digit code on screen (repeated every ~25s). Entering that code on the website
  identifies them within a few seconds; no typing in game.
- `identify` (also `login`) → shows the code again (or a fresh one once it expired).
- Once identified: `Name is identified on MegaHealth.`
- `!1v1`, `!2v2`, `!3v3`, `!4v4` in chat → asks for players on our
  Discord, with your server's name and address (as registered on the site).
  Once a minute.
- `mhstatus` → shows their current MegaHealth status.
- Nothing is remembered between connections: every time a player connects with a
  registered nick they get `[FAKE]` and a new code, even right after a reconnect.
  Only dropping out of a running match is different: back within 5 minutes from
  the same address they go on playing. Otherwise (new address, later) they
  identify and are put back on their place by themselves.
- Who stays connected for almost a day identifies again, between two matches.
- The join code (4 digits) is sent by the game itself; who restarted the game types
  `ghost <code>`. After 3 wrong codes an address can't use codes for the rest of
  the match, identifying still works.
- Match stats only go to the accounts of players who identified on your server.

Server console lines start with `MegaHealth:`.

## Failure behaviour

If the site is unreachable or your key is wrong, the server logs it and
**fails open**: games go on and nobody is marked `[FAKE]`.
