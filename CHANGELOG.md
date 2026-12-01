# Changelog

Newest first. Version numbers match the badge in the README.

## 5.0

Renamed to Switchback. The install folder and the scheduled task names keep the
old `opencode-unlimited` spelling so an existing install upgrades in place; only
the product name, the executable, and the window title changed.

### Fixed

- **Rotation on Tor and custom pools.** The guard held every rotation back while
  a response was still streaming. That is only true on WARP, where a reconnect
  resets every live socket; a new circuit or proxy node leaves open streams
  alone. The quiet-window rule is now WARP and Clean only.
- **Auto-start would not stay off.** When task registration was refused the
  installer fell back to `HKCU\...\Run` values, and nothing removed them later.
  Deleting the tasks then still started Keeper and Guard at the next logon. Both
  storage paths are cleared together now, the Watchdog task is included, and a
  refused disable is reported instead of claimed as a success.
- **Doctor on IPv4 exits.** An IPv4 egress on Tor or a custom pool is expected
  and is no longer reported as a broken `/64` rotation.

### Changed

- README rewritten. The duplicated v3.0 section, the stale "Tor exits are
  refused" line, and the broken UTF-8 in two tables are gone.
- `install.sh` fetches from this repository instead of the removed GitHub
  mirror.
- Frozen build accepts `--worker watchdog`, so the packaged app can run the
  recovery agent without the Python sources.

## 4.0

- Two-lane block relay in `relay/`: `prefix`, `warpgate`, and `hybrid`.
- WarpGate pool for operators without an IPv6 allocation.
- Guard falls back to Tor when the WARP allowance stops following the rotated
  address, instead of parking rotation until the reset.
- Relay wall pickup through `lane/relay_wall.json`.
- Redesigned dashboard.
