# self-update Specification

## Purpose

How secretctl installs the latest release of itself, by hand or from a session-start hook, and reports its version.

## Requirements

### Requirement: Manual update

`secretctl update` SHALL install the latest release over the running binary, symlinks resolved, when its tag differs from the running version, including an older tag, regardless of throttle, build kind and release age. It SHALL print one line in either case, fail with a non-zero exit on any error, and record the check time on success.

#### Scenario: New release
- **WHEN** the latest release tag differs from the running version
- **THEN** it is installed and `secretctl updated vX → vY.` is printed

#### Scenario: Latest release is older
- **WHEN** a release was withdrawn and the latest tag is older than the running version
- **THEN** the older release is installed, by the manual and the scheduled command alike

#### Scenario: Already current
- **WHEN** the latest release tag equals the running version
- **THEN** nothing is downloaded and `secretctl is already at vX.` is printed

### Requirement: Scheduled update

`secretctl update --scheduled` SHALL do nothing for a `dev` build. When the check time can be stored, it SHALL check at most once per 24 hours, recording the check before the lookup. It SHALL install only a release published at least 3 hours ago, treating an unreadable publish time as too new. It SHALL exit 0 on every failure, print nothing unless something was installed, and report failures only with `--debug`.

#### Scenario: Failed lookup
- **WHEN** the lookup fails
- **THEN** the command exits 0 silently and does not look up again for 24 hours

#### Scenario: Young release
- **WHEN** the latest release was published less than 3 hours ago
- **THEN** nothing is installed

### Requirement: GitHub access through gh

secretctl SHALL reach GitHub only through the `gh` CLI, with prompts disabled, and SHALL NOT read, handle or print a GitHub token. A release tag that is not `vMAJOR.MINOR.PATCH` SHALL be rejected before any download.

#### Scenario: gh missing or logged out
- **WHEN** `gh` is not installed or not logged in
- **THEN** the manual command fails with the reason and the scheduled command stays silent

### Requirement: Verified replacement

Before replacing the binary, secretctl SHALL match the downloaded file's SHA-256 against `checksums.txt` and SHALL require `<file> version` to print exactly `secretctl <tag>`. The installed binary SHALL change only by an atomic rename. Temporary files SHALL be removed, also on SIGINT, SIGTERM or SIGHUP; leftovers of a killed run older than an hour SHALL be removed by the next install.

#### Scenario: Verification fails
- **WHEN** the checksum or the reported version does not match
- **THEN** the installed binary is unchanged and no temporary files remain

### Requirement: Version reporting

`secretctl version` and `--version` SHALL report the link-time version. Without one they SHALL report the module version when it is exactly `vMAJOR.MINOR.PATCH`, and `dev` otherwise.

#### Scenario: Installed with go install
- **WHEN** the binary was built by `go install …@v1.2.0`
- **THEN** it reports `v1.2.0`

### Requirement: Release assets

Each release cut by the pipeline SHALL carry `secretctl_<os>_<arch>` binaries for darwin and linux on amd64 and arm64, stamped with the tag, and a `checksums.txt` in `sha256sum` format. A re-run of the pipeline on the same commit SHALL publish a release that a failed publish left missing, only when no newer tag exists.

#### Scenario: Re-run after a failed publish
- **WHEN** the pipeline that cut a tag is re-run, the tag has no published release and no newer tag exists
- **THEN** the release is built from the tag and published

#### Scenario: No release cut
- **WHEN** the commits since the last tag call for no release
- **THEN** the publish step succeeds without publishing
