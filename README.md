# Switchback

[![Version](https://img.shields.io/badge/version-5.0-6b8cff?style=flat-square)](#)
[![License: MIT](https://img.shields.io/badge/license-MIT-yellow.svg?style=flat-square)](https://opensource.org/licenses/MIT)
[![Platform](https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078d4?style=flat-square)](#linux)

Switchback rotates the egress address that OpenCode's free tier is metered on,
and picks the running chat back up after the swap. Five routes: Cloudflare WARP,
a clean WireGuard endpoint, Tor, your own proxy pool, and a relay you host.

![Switchback dashboard](assets/ui-preview.png)

Keep the credit and the MIT license if you fork this. Don't strip the author
and ship it as your own work.

The folder under `%LOCALAPPDATA%` is still called `opencode-unlimited`, and so
are the scheduled tasks. That is the upgrade path, not a leftover: existing
installs replace their files in place instead of ending up with two copies
fighting over the same ports.

## What it does

OpenCode's free allowance is counted against the public address your requests
arrive from, not against a session or an account. A `/64` on IPv6, a `/32` on
IPv4, per UTC day, counted in requests.

So Switchback changes the address. When the client logs a free-limit error the
guard rotates the route, deletes the lockout row OpenCode Desktop writes into
`drafts.sqlite`, reloads the window and sends `continue`. History stays where it
is; only the two lockout keys are touched.

That is the whole trick, and it is worth knowing where it stops working: if two
confirmed new addresses both come back walled, the allowance is not following
the address any more. On WARP the guard then moves the lane to Tor instead of
reconnecting the tunnel forever. On Tor and custom pools it just swaps the exit
and moves on.

## Quick start (Windows)

No Python needed, the app is a single executable.

1. Download `Switchback.exe` from the repository root and run it. A SmartScreen
   prompt is expected on an unsigned build; see [the note below](#smartscreen).
2. The left panel carries the worker switches. Keeper, Guard, Desktop App
   Proxy and Auto-Resume are on by default. Leave them on.
3. Use OpenCode the way you always do. When the wall shows up, the guard
   rotates and resumes.

Nothing else to configure. The tabs are there when a route needs tuning.

## Routes

| Route | What it changes | Needs |
| --- | --- | --- |
| WARP | new `/64` from a re-registered WARP tunnel | Cloudflare WARP installed |
| Clean endpoint | which Anycast edge the tunnel dials | WARP, plus a ping test |
| Tor | new circuit, new IPv4 exit | Tor Expert Bundle (in-app download) |
| Custom pool | next node in your list, exit verified | a local SOCKS5/HTTP proxy |
| Relay | a block you own on a VPS | see [relay/](relay/README.md) |

Pick a tab, pick the route. The guard handles rotation on all five.

**WARP.** Full TUN on Windows keeps the adapter alive, which is what the `/64`
rotation needs. On Linux and on a VPS use the isolated proxy on
`127.0.0.1:40000` instead, so SSH and the host's own routing are left alone.
Use the WireGuard protocol, not MASQUE: MASQUE rides UDP 443, and some ISPs
throttle that into uselessness.

**Clean endpoint.** For networks where Cloudflare's default Anycast addresses
are blocked or throttled. Ping test, pick the lowest number, apply. If WARP
reports `CF_HAPPY_EYEBALLS_MITM_FAILURE`, this is the fix, along with resetting
the tunnel keys.

**Tor.** Start the daemon from the tab, or let it attach to Tor Browser on
`9150`. Rotation is `SIGNAL NEWNYM` and a wait for a different exit address.
Shared exits are often already spent, which is why a fast wall on Tor is
answered with another circuit rather than a pause.

**Custom pool.** Paste addresses one per line (`127.0.0.1:7890`), or separated
by commas. SOCKS5 or HTTP. The node counts as rotated only after the exit
address has been checked from outside.

**Relay.** A CONNECT tunnel you run yourself, which hands each client a sticky
egress block and rotates it when it burns. It exists because WARP's `/64` pool
is shared and largely spent, and Tor exits are shared too. Setup, capacity math
and the token flow live in [relay/README.md](relay/README.md).

## What the switches do

- **Keeper** keeps the WARP tunnel connected and repairs it when it drops.
- **Guard** reads OpenCode's log, decides when a rotation is real, and drives
  the route change.
- **Desktop App Proxy** points the OpenCode desktop app at this proxy and clears
  the lockout rows after a successful rotation.
- **Auto-Resume** sends `continue` to the chat that was waiting. On by default;
  turn it off if you would rather press it yourself.
- **Strict mode** fails a request instead of falling back to a direct
  connection. Leave it off unless a leaked request is worse than a failed one.
- **Auto-Repair** is on and only does safe things: start a stopped proxy,
  reconnect WARP, rebuild the tunnel, retire a dead edge. It never changes your
  route, clears chats, restarts OpenCode, or deletes the WARP registration, and
  it leaves workers you turned off alone.

Streaming responses are protected on WARP and Clean only. Reconnecting WARP
tears the adapter down and resets every live socket, so the guard waits for the
session to go quiet before it reconnects. A Tor circuit swap or a new proxy node
does not touch open sockets, so those rotate immediately on a 75 second cooldown.

## The allowance window

When the wall comes back twice on confirmed new addresses, the pause the guard
takes *is* the window: nothing to press, when it ends the guard clears the
lockout and continues the chats that were waiting. `Try now` forces one more
address if you want to test it.

A reboot or a fresh start is handled too. On launch the guard looks for chats
whose last message is the limit error and queues them.

This is address rotation. It gets a fresh bucket when the provider hands one
out; it does not invent capacity that is not there. If every address you can
reach shares a spent bucket, the wall is real, and the answer is another route,
another provider, or the paid tier.

## Patching the desktop wording (optional)

OpenCode Desktop ships its strings inside `resources/app.asar`, including the
subscribe card that replaces the chat box. `src/desktop_brand.py` rewrites that
copy and nothing else, in place, by appending changed files and moving the
header. No second copy of the 230 MB archive is stored.

```
python src/desktop_brand.py status     what is installed, what would change
python src/desktop_brand.py apply      rewrite the copy
python src/desktop_brand.py restore    put the archive back, byte for byte
```

Close OpenCode first; it holds the archive open. The module refuses to patch a
build whose Electron integrity fuse is enabled, because a rewritten archive
would stop the app from starting. If an app update replaces the file, the
service reapplies the copy on its next tick.

## Troubleshooting

**Free-limit banner stays in an open chat.** The client is still holding the
lockout row. `Deep Reset` in the dashboard, or `Ctrl+R` in OpenCode.

**`ECONNRESET` in the middle of an answer.** A connection was cut after bytes
arrived. Providers recycle long-lived streams, and so do ISPs. Look at the Proxy
tab: lines on different edges mean upstream is dropping you, repeated lines on
one edge are what Re-roll clears. The proxy keeps TCP alive on both sockets and
drains the client when upstream sends FIN, so Windows closes with FIN instead of
turning a finished response into a reset. A reset that happens after your client
already stopped reading is not counted against the route.

**`503` from the proxy.** The selected edge or the tunnel is not answering.
`Fix WARP (Reset Keys)` if the tunnel is down, `Re-roll` if only the edge is.

**WARP stuck on `Connecting...`.** Usually dropped UDP or stale keys. Reset the
keys, then pin an endpoint from the Clean Endpoint tab (port 2408 or 500).

**`Network: unstable`.** High latency, not a dead link. Traffic is still
flowing; leave the registration alone.

**Port 41987 or 42914 already in use.** Usually a socket left behind by a forced
shutdown. `Fix Port Conflict` restarts OpenCode's service through its own CLI
and re-wires the proxy.

**Linux: `WARP proxy port 40000 is not listening`.** `systemctl --user restart`
the guard, or `sudo systemctl restart opencode-unlimited-keeper`.

### SmartScreen

PyInstaller executables get flagged by reputation checks, unsigned ones more
than most. The build disables UPX and embeds a version resource to stay out of
the way of heuristics, which is all it can do. Verify the file against the
repository, build it yourself, or sign it: `OUC_SIGN_PFX` plus
`OUC_SIGN_PASSWORD`, or `OUC_SIGN_THUMBPRINT`, with `signtool.exe` on `PATH`.

## How traffic flows

```
OpenCode Desktop / CLI
        |
        v  HTTP(S) via service.json
127.0.0.1:41987  proxy (keepalive, edge failover, stream accounting)
        |
        +-- WARP full TUN      system adapter      fresh /64
        +-- WARP isolated      127.0.0.1:40000     fresh /64
        +-- clean endpoint     wg ip:2408          fresh /64
        +-- Tor                127.0.0.1:9050      fresh IPv4 exit
        +-- custom pool        node 1, 2, 3...     verified upstream
        +-- relay              TLS CONNECT         block owned by you
                                |
                                +-- prefix    source-bound IPv6
                                +-- warpgate  isolated WARP registration
                                +-- hybrid    prefix first, then warpgate
```

The relay is reached through the Custom Proxy tab with a `relay://` string, so
there is no sixth control to learn.

## Linux

```bash
bash install.sh
```

Debian, Ubuntu, Fedora, Arch, openSUSE, NixOS. State and workers go to
`${XDG_DATA_HOME:-$HOME/.local/share}/opencode-unlimited`, the `opencode` shim to
`${XDG_BIN_HOME:-$HOME/.local/bin}`.

### Arch Linux

```bash
sudo pacman -S --needed git base-devel
git clone https://github.com/JollKimochi/opencode-unlimited.git
cd opencode-unlimited
bash install.sh
```

`install.sh` pulls `cloudflare-warp-bin` from the AUR through `yay` or `paru`;
install one of them first if neither is present. The proxy lane only speaks
MASQUE — `warp-keeper.sh` and `zen-hop.sh` set the protocol on every connect,
because a stored WireGuard override makes `WarpProxy` fail with
`InvalidKey("Proxy mode only supports MASQUE")`.

The lane starts the same Python proxy on an ephemeral loopback port and hands it
to the launched process only. Pointing `HTTPS_PROXY` at WARP's SOCKS listener
does not work; Bun ignores `socks5://` proxy variables, which is why the HTTP
CONNECT proxy exists on both platforms.

Two units: `opencode-unlimited-keeper.service` (root) and
`opencode-unlimited-guard.service` (user, with lingering when the installer can
enable it). Sudoers gets the exact commands the workers use and nothing else, so
a guard tick never hangs waiting for a password it cannot get. `OUC_WARP_MODE`
selects proxy or TUN; the installer picks proxy because a VPS that loses its
default route loses your SSH session with it.

`opencode-unlimited-doctor` checks the proxy modules, WARP's port, the shim,
both units, the kill-switch when TUN is on, and stale pause files.

## Build and test

```bash
git clone https://gitlab.com/Shadowy_Sphinx/opencode-unlimited.git
cd opencode-unlimited
pip install -r requirements.txt
```

Windows executable:

```powershell
powershell -ExecutionPolicy Bypass -File .\build_multi_exe.ps1
```

Tests (Windows; they drive scheduled tasks, the registry and the WARP client):

```powershell
python -m unittest discover -s tests -p "test_*.py"
```

The build publishes through a retrying file swap, so an executable that is
currently running produces a readable error instead of `WinError 5`.

The module layout, the request path, the rotation pipeline and the state files
are described in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Credit

Built and maintained by [Avatar (Shadowy_Sphinx)](https://gitlab.com/Shadowy_Sphinx).
Repository: [Shadowy_Sphinx/opencode-unlimited](https://gitlab.com/Shadowy_Sphinx/opencode-unlimited).

MIT, copyright 2026 Avatar (Shadowy_Sphinx).
