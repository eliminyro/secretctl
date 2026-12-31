## Why

secretctl has no published binaries and no way to update itself, so each machine stays on whatever was last built there.

## What Changes

- New `secretctl update` command: installs the latest GitHub release over the running binary. `--scheduled` is the form for a Claude Code `SessionStart` hook.
- A new `internal/selfupdate` package. The repository is private, so it reaches GitHub through the `gh` CLI.
- `version` reports the module tag for `go install …@vX.Y.Z` builds.
- The release pipeline publishes per-platform binaries and `checksums.txt`.

## Capabilities

### New Capabilities

- `self-update`: manual and scheduled updates, verification before replacement, version reporting and release assets.

### Modified Capabilities

None.

## Impact

- New files: `cmd/update.go`, `internal/selfupdate/`.
- Changed: `cmd/root.go`, `.woodpecker/release.yml`, `README.md`, `.gitignore`.
- Updating needs `gh` installed and logged in.
