## ADDED Requirements

### Requirement: HTTP source without credentials

secretctl SHALL read the latest release from `api.github.com` and download its assets from `github.com` under `eliminyro/secretctl`, without reading or sending a token. No configuration or environment variable SHALL change these addresses; the standard proxy variables SHALL apply.

#### Scenario: Token in the environment
- **WHEN** `GH_TOKEN` or `GITHUB_TOKEN` is set
- **THEN** no request carries an authorization header

### Requirement: Release data is not trusted

Asset addresses SHALL be built from the release tag, which SHALL be rejected before any download unless it is `vMAJOR.MINOR.PATCH`. A redirect from https to http SHALL be refused. A binary over 64 MiB, or release data or checksums over 1 MiB, SHALL be an error.

#### Scenario: Oversized binary
- **WHEN** the downloaded binary is larger than 64 MiB
- **THEN** the update fails and the installed binary is unchanged

### Requirement: Request failures

A failed request SHALL name its address and the cause, and a 403 or 429 SHALL mention GitHub's rate limit. The manual command SHALL report a timeout as a timeout and a cancellation as a cancellation.

#### Scenario: Error status
- **WHEN** a request is answered with a status other than 200
- **THEN** the manual command fails naming the status and address, and the installed binary is unchanged

### Requirement: Background check

When a command runs, a release build SHALL start a background check, unless a check or a start happened in the last 24 hours; a time 24 hours or more in the future does not count. It SHALL NOT do so for `update`, `version`, `help` or completion commands, or when the start time cannot be stored. With `--debug` it SHALL say whether it started one, and why not.

#### Scenario: First command of the day
- **WHEN** a release build runs a command and the last check is older than 24 hours
- **THEN** a background check starts

#### Scenario: Development build
- **WHEN** the running version is not a release
- **THEN** no background check starts

#### Scenario: Stamp cannot be stored
- **WHEN** the cache directory cannot be written
- **THEN** no background check starts

### Requirement: Background check does not affect the command

The background check SHALL be `<own executable> update --scheduled`, detached from the command's session and standard streams and keeping none of the caller's other descriptors. It SHALL start before the command runs, pass nothing from the command's arguments, and leave the command's output and exit code unchanged.

#### Scenario: Caller holds a lock
- **WHEN** a command is run with a lock or pipe open on another descriptor
- **THEN** it is released when the command ends, while the check is still running

#### Scenario: Start fails
- **WHEN** the background process cannot be started
- **THEN** the command behaves as if no check was due

### Requirement: Restricted child environment

The background check and the smoke test SHALL receive only `HOME`, `XDG_CACHE_HOME`, `PATH`, `TMPDIR`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and the proxy variables, so a secret in the environment does not reach them.

#### Scenario: Secret in the environment
- **WHEN** secretctl runs with another variable set
- **THEN** neither child process has it

### Requirement: Check outcome

The record of the last check SHALL hold its outcome, `ok` or the error on one line, and SHALL be replaced by rename. `--debug` SHALL report how long ago and how the last check ended, or how long ago one was started. A successful manual update SHALL renew both times.

#### Scenario: Repeated failure
- **WHEN** a check failed and a command runs with `--debug` within 24 hours
- **THEN** it says when the check ran and why it failed

## MODIFIED Requirements

### Requirement: Scheduled update

`secretctl update --scheduled` is the background check and SHALL NOT be listed in help. It SHALL do nothing unless the version is a release. When the check time can be stored, it SHALL check at most once per 24 hours, recording the check before the lookup. It SHALL install only a release published at least 3 hours ago, treating an unreadable publish time as too new. It SHALL exit 0 on every failure, print nothing unless something was installed, and report failures only with `--debug`.

#### Scenario: Failed lookup
- **WHEN** the lookup fails
- **THEN** the command exits 0 silently and does not look up again for 24 hours

#### Scenario: Young release
- **WHEN** the latest release was published less than 3 hours ago
- **THEN** nothing is installed

#### Scenario: Check time in the future
- **WHEN** the recorded check time is 24 hours or more in the future
- **THEN** the check runs

### Requirement: Release assets

Each release cut by the pipeline SHALL carry `secretctl_<os>_<arch>` binaries for darwin and linux on amd64 and arm64, stamped with the tag, and a `checksums.txt` in `sha256sum` format. Re-running the failed publish job, or starting the release workflow on the tag, SHALL publish a release that a failed publish left missing, only when no newer tag exists.

#### Scenario: Re-run after a failed publish
- **WHEN** the failed publish job of a tag is re-run, the tag has no published release and no newer tag exists
- **THEN** the release is built from the tag and published

#### Scenario: No release cut
- **WHEN** the commits since the last tag call for no release
- **THEN** the publish step succeeds without publishing

## REMOVED Requirements

### Requirement: GitHub access through gh

**Reason**: The repository is public.

**Migration**: None. `gh` is no longer needed.
