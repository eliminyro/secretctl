## Context

claude-hook-engine updates itself from public GitHub releases. secretctl follows the same logic, but its repository is private.

## Goals / Non-Goals

**Goals:** manual and unattended updates that never leave a broken binary behind.

**Non-Goals:** config file settings, signature verification, Windows assets.

## Decisions

- **`gh` for all network access.** It already holds the user's login, so secretctl never reads or handles a token.
- **Constants** for the repository (host-qualified, so `GH_HOST` does not apply), the 24 hour throttle, the 3 hour minimum release age and the download limits (5 minutes manual, 60 seconds scheduled).
- **Target is the running binary** (`os.Executable`, symlinks resolved).
- **Stamp file in `<user cache dir>/secretctl-update/`**, apart from `~/.cache/secretctl`, which holds the Vault token.
- **Temp directory beside the target**, so the final rename is atomic. That rename is the only write to the installed binary. Signals cancel the run so the directory is removed.
- **The publish step works from tags.** It publishes the newest `vX.Y.Z` tag cut from the pipeline's commit unless that release exists, so a re-run repairs a failed publish. Tags of other commits are left alone, since their release may have been withdrawn.

## Risks / Trade-offs

- Checksums come from the same release as the binary: they catch corruption, not a compromised repository.
- A binary in a directory the user cannot write to is not updated; the manual command reports the error.
