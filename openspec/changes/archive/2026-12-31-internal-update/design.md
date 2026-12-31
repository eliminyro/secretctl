## Context

secretctl updates itself from the GitHub releases of its public repository.

## Goals / Non-Goals

**Goals:** updates with no dependency, login or configuration, at no visible cost to a command.

**Non-Goals:** an opt-out setting, signature verification, Windows assets.

## Decisions

- **Plain HTTPS with fixed hosts.** The base URLs are fields of the updater that only tests change. Asset addresses are built from the validated tag, never read from the payload.
- **Trigger in the root command's pre-run**, because `exec` and `ssh` leave through `os.Exit`.
- **Detached child** running `update --scheduled` with null stdio, its own session, `/` as directory and an allowlisted environment, which the smoke test also gets.
- **The child closes descriptors lacking close-on-exec** before doing anything else. The parent cannot mark them, since `exec` commands rely on them.
- **One download limit of 5 minutes.** Nobody waits for the background check.
- **Two stamp files.** The parent skips the start when `last-check` or `last-start` is younger than 24 hours, and writes `last-start` first. The child and any other `--scheduled` caller are gated by `last-check`, so they never mistake the parent's stamp for a finished check. An unstorable stamp starts nothing. `last-check` holds the outcome, and both files are replaced by rename.

## Risks / Trade-offs

- Commands started at the same moment can each start a check.
- Checksums come from the same release as the binary: they catch corruption, not a compromised repository.
