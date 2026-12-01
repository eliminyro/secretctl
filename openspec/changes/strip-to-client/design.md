## Context

This repo currently ships one binary doing two unrelated jobs: an interactive CLI for a human, and an unattended HTTP daemon serving CI. Around them sit four storage backends, an encrypted TTL cache, a rotation engine, mTLS certificate management, and OIDC auth.

Only two of those pieces are genuinely used. `exec` is invoked constantly, through claude-hook-engine, on the laptop. The `/wp` endpoint served CI — and now has its own service. Everything else is either dead weight or actively harmful to maintain.

Constraints:

- **`exec` must not regress.** It is wired into the shell workflow via hooks, and `vault kv get` is blocked on the assumption that `exec` works. Breaking it breaks daily work everywhere at once.
- **`/wp` must keep serving until its replacement holds the hostname.** Removing the server here is safe only in code; it is unsafe the moment a client-only image reaches the deployed container.
- **The `secrets` skill is unaffected** — verified: it invokes Vault directly through its own script and never calls this binary.

## Goals / Non-Goals

**Goals:**

- A CLI that resolves templates, runs commands, and browses providers. Nothing else.
- No state: no database, no cache, no sync, no daemon. The one exception is the Vault AppRole client token, cached at `~/.cache/secretctl/vault-approle-token.json` (0600) so each run does not log in again.
- Read-only providers.
- `CGO_ENABLED=0`.
- Sever the `remote.url` coupling that pins a hostname to this repo.

**Non-Goals:**

- **Preserving the storage feature set.** `store`/`list`/`history` are removed, not reimplemented elsewhere. If a local secret store is ever wanted again it should be a separate tool with its own justification.
- **Migrating existing local-store data.** See Decisions.
- **Reworking `exec`, templates, or the leak guard.** They are the reason this repo survives; they are left alone.
- **Deleting the repo.** The client remains genuinely useful.

## Decisions

### Delete storage rather than reimplement it

The four backends, the sync wrapper, and every command built on them are removed outright.

*Why:* the local store solved a problem the templates already solve better. `{{vault:...}}` reaches the real source of truth; a local copy is a second place for a secret to live, go stale, and leak. Removing it shrinks the attack surface and the maintenance burden at once.

*Alternative considered:* keep a minimal local store for offline use. Rejected — "offline" is not a real scenario here (the laptop is online whenever it is working), and a cached-secrets store is exactly the sort of thing that quietly serves a revoked credential.

### No data migration

Existing local-store contents are abandoned, not exported.

*Why:* the store holds copies of secrets whose authoritative versions live in Vault and GCP. There is nothing in it that is not recoverable from the provider, so a migration path would be ceremony around data that should not have been duplicated. Anything genuinely unique in there should be written to a provider before merging — called out as a pre-merge task rather than solved in code.

### Providers lose write verbs entirely

`Writer`, `Put`, `Patch`, `Delete`, and `Supports` are removed from the interface and all 7 implementations.

*Why:* writes existed to feed the local store and to mirror secrets between backends. With the store gone the verbs have no caller. Leaving them would keep a large, credential-privileged, untested surface alive for no consumer — and would keep this binary needing write-capable tokens it no longer has any reason to hold.

*Consequence worth stating:* the tokens this client uses can now be scoped read-only. That is a security improvement, not merely a cleanup.

### `get` requires `--field` and reads from the provider

`get` survives, but only in its provider-reading form; `--local` and the store-backed path go.

*Why:* the useful half of `get` was always "show me this field". The other half only made sense with a local store behind it. Keeping the useful half preserves a real capability without keeping the store.

*Alternative considered:* remove `get` entirely, on the grounds that printing secrets is discouraged and the leak guard exists to prevent it. Rejected as too aggressive — inspecting a value manually is a legitimate operator action, distinct from piping it into a command's output.

### Tolerate stale config sections instead of rejecting them

Removed config sections are ignored, not treated as parse errors.

*Why:* the config file on the laptop still carries `remote`, `store`, and `crypto` sections. Failing on an un-migrated file would break `exec` — the one thing that must never break — at the exact moment of upgrade. Silently ignoring unknown sections makes the upgrade a non-event. The config file can be tidied whenever.

### The pipeline is removed, not trimmed

`.woodpecker/` is deleted for the duration of this refactor.

*Why:* nothing is left for it to gate. No image is published and no service is deployed, so a CLI that installs with `go install` gains nothing from a pipeline run — while a direct push to master would still trigger one. Trimming it to test/fmt/lint was the alternative; removing it is simpler and avoids a half-useful pipeline nobody trusts.

*Cost, stated plainly:* lint and tests now run only locally, and nothing prevents an unlinted push. That is a real regression in rigour and should be reversed once the refactor settles — tracked as a follow-up task. Running `golangci-lint` locally before this change already proved its worth: it found 13 orphaned write-path helpers the compiler happily accepted.

## Risks / Trade-offs

- **Publishing a client-only image would break the deployed `/wp` container**, taking down every CI pipeline. *Mitigation:* remove `build-push` and `deploy` in this change, and pin the deployed stack to an immutable tag *before* merging. Both are tasks here, not assumptions. This is the single most dangerous aspect of the change and the reason the task list starts with the pin.

- **`exec` regressions would break the shell workflow everywhere**, silently, since hooks rewrite commands transparently. *Mitigation:* `exec`, `template`, `leakguard`, `executor`, and `memguard` are not touched; their tests are kept intact; and the smoke test that runs `exec` against a live Vault stays in the pipeline.

- **An un-migrated config file could break startup** at the worst moment. *Mitigation:* unknown sections are ignored by design, with a test asserting a legacy config still loads.

- **Local-store data is discarded.** *Mitigation:* a pre-merge task to confirm nothing unique lives there. Everything in it should be recoverable from a provider by construction.

- **No CI runs during the refactor**, so a broken or unlinted commit can reach master unnoticed. *Mitigation:* run `go build`, `go vet`, `gofmt`, `go test`, and `golangci-lint` locally before every push, and restore a minimal pipeline once the refactor settles.

- **Losing `sync`/`list`/`history` may be missed** in ways not anticipated. *Mitigation:* confirm with the operator before merging rather than discovering afterwards. Git history preserves the implementations if one needs resurrecting as a separate tool.

## Migration Plan

1. **Pin the deployed stack** to an immutable image tag so no future deploy can pull a client-only `latest`.
2. **Confirm the local store holds nothing unique**, and that `sync`/`store`/`list`/`history` are genuinely unused.
3. **Merge this change.** Nothing is published, so production is untouched.
4. **Remove `remote.*`** from the laptop config file.
5. **Reinstall** with `go install`.
6. The replacement service takes the hostname; the pinned stack is then deleted.

**Rollback:** revert the merge and reinstall. Nothing is deployed and no data is migrated, so there is no state to unwind.

## Open Questions

- **Are `sync`, `store`, `list`, or `history` used at all today?** If any is, it needs a home before removal. Assumed unused pending confirmation.
- **Does the local store hold anything not present in a provider?** Assumed no, by construction.
- **Should the client's provider tokens be re-scoped read-only** now that write verbs are gone? A follow-up, and a genuine security win rather than housekeeping.
