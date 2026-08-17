## Why

secretctl was built as a personal secrets hub: a CLI *and* an HTTP server, 7 providers, 4 storage backends, an encrypted TTL cache, a rotation engine, mTLS, OIDC auth. That scope proved cumbersome to develop and maintain, and much of it never earned its keep — the rotation engine was never wired up, and `vault.Provider.Rotate` still returns *"not implemented"*.

What is genuinely load-bearing is one thing: **`secretctl exec`**. claude-hook-engine rewrites `{{vault:...}}` and `{{gcp:...}}` templates in arbitrary shell commands into `secretctl exec`, and `vault kv get` / `gcloud secrets versions access` are hook-blocked precisely because `exec` is the sanctioned path. Everything else is either unused or better served elsewhere.

The `/wp` Woodpecker secret extension — the other genuinely-used piece — now lives in its own service, which is deployed separately. It does not belong in a laptop CLI.

There is also a concrete unblock. The client currently syncs to a remote server via `remote.url`, pointed at the same hostname that serves `/wp`. That coupling is the last thing preventing that hostname from being handed over to its replacement. Removing the client's remote/store layer severs it.

## What Changes

secretctl becomes **client-only**: resolve secret templates, run commands, browse providers. Stateless, no daemon, no database, no server.

- **BREAKING — the HTTP server is removed.** `serve`, the `/wp` endpoint, auth, middleware, and mTLS certificate management all go. Serving is another service's job now.
- **BREAKING — all local and remote storage is removed.** The sqlite/encrypted/postgres/HTTP store backends, the push-on-write sync wrapper, and `remote.*` config. With them go `store`, `sync`, `put`, `patch`, `delete`, `list`, `history`, and `rotate`.
- **BREAKING — the TTL cache is removed**, along with its stale-fallback path. Provider reads go straight to the provider, every time.
- **BREAKING — providers become read-only.** The `Writer` interface and `Put`/`Patch`/`Delete`/`Supports` are removed from all 7 providers.
- **BREAKING — `get` requires `--field`** and reads from the provider. Its local-store mode and `--local` flag are gone.
- **BREAKING — `--offline` / `SECRETCTL_OFFLINE` is removed.** With no local state there is nothing to be offline with.
- **Config shrinks to `providers:`.** The `server`, `auth`, `store`, `crypto`, `notify`, `remote`, `cache`, and `woodpecker` sections are all removed.
- **Four dependencies leave `go.mod`**: `mattn/go-sqlite3` (cgo), `jackc/pgx`, `go-chi/chi`, `yaronf/httpsign` → `CGO_ENABLED=0` static binaries.
- **The CI pipeline is removed** for the duration of the refactor. Nothing is published and nothing is deployed, so there is nothing left for it to gate; checks run locally until a minimal pipeline is restored.

**Preserved exactly**: `exec` and its template/leakguard/executor/memguard path, plus `provider`, `ssh`, and `tree`.

## Capabilities

### New Capabilities

- `client-cli`: What the client is and is not — template resolution and command execution against read-only providers, with no persistence, no daemon, and no network state.

### Modified Capabilities

None. No specs exist in this repo yet; this change establishes the first.

## Impact

**Removed**: `internal/{cache,store,sync,server,auth,middleware,notify,crypto,pki,rotation}` and 12 of 20 `cmd/` files. Roughly 70% of the codebase.

**Live systems**:
- **The laptop client** — `~/.config/secretctl/config.yaml` must drop `remote.*`. Anything relying on `sync`/`store`/`list`/`history` stops working; confirm none is in use before merging.
- **The `/wp` endpoint in production** — see the sequencing risk below. This is the dangerous part of the change.
- **claude-hook-engine** — unaffected, provided `exec` keeps working. It is the reason this repo still exists.

**Unaffected**: the `secrets` skill, which talks to Vault directly via its own script and never invokes secretctl.

## Sequencing

The homelab stack runs this repo's image with `pull: always` and `command: serve`, so a client-only image reaching `:latest` would be pulled into a container that can no longer start — taking `/wp` down and failing every CI pipeline.

Removing `build-and-push` in **this same change** is what prevents that. Woodpecker builds a push using that commit's own pipeline config, so the merge itself publishes nothing, and `:latest` stays frozen at the current server build indefinitely. `pull: always` keeps pulling exactly what runs today.

Order:

1. Merge this change. Nothing is published; the running container is untouched.
2. Verify `/wp` still serves.
3. Remove `remote.*` from the laptop config and reinstall the client.
4. The replacement service takes the hostname, and the old stack is deleted at that point.

Pinning the deployed image to an immutable tag is worthwhile insurance against a later stray manual push, but it is not a merge blocker and is tracked as optional.

**Verified before planning:** the local store file is never created unless a storage command runs, and it does not exist on this machine — so `store`, `sync`, `list`, and `history` have never been used, and there is no data to migrate.
