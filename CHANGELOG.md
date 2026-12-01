# Changelog

Notable changes to this project, newest first. Version numbers match the
dashboard badge.

## Unreleased

### Fixed

- **Rotation on Tor and Custom.** The guard used to hold every rotation back
  while a response was still streaming. That is only true for WARP, where a
  reconnect resets every open socket; a new Tor circuit or proxy node leaves
  live streams alone. The quiet-window rule now applies to WARP and Clean only.
- **Auto-start could not be turned off.** When task registration was denied the
  installer fell back to `HKCU\...\Run` values, and nothing removed them later.
  Deleting the scheduled tasks therefore still started Keeper and Guard at the
  next logon. Both storage paths are now cleared together, the Watchdog task is
  covered, and the dashboard reports a refused disable instead of claiming
  success.
- **Doctor on IPv4 exits.** An IPv4 egress on Tor or Custom is expected and is
  no longer reported as a broken WARP `/64` rotation.
- **Model traffic on the selected route.** The client ignores proxy environment
  variables, so inference is pinned to the local relay through the provider
  entry; the keeper owns the relay and the service watchdog rebinds it.

### Added

- `--worker watchdog` in the frozen build so the packaged app can run the
  recovery agent without the Python sources.
- GitLab syntax pipeline.
