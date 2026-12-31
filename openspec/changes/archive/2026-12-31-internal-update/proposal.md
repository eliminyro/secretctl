## Why

The repository is public, so updating needs no GitHub login, and secretctl can keep itself current without a hook in anyone's settings.

## What Changes

- Releases are looked up and downloaded over HTTPS without credentials. The `gh` CLI is no longer used.
- secretctl starts its own background check when a command runs.
- `update --scheduled` becomes a hidden internal entry point.
- README: installing with `curl`, how updates happen, and which providers can be written.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `self-update`: the release source and what triggers an unattended check.

## Impact

- New: `cmd/autoupdate.go`, `cmd/detach_unix.go`, `cmd/detach_windows.go`.
- Changed: `internal/selfupdate/`, `cmd/root.go`, `cmd/update.go`, `README.md`, `test/e2e/helpers_test.go`.
