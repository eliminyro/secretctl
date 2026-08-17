## 1. Pre-merge safety

**Re-assessed:** the deployed container is protected by removing `build-and-push` in this same
change (task 8.1), not by pinning. Woodpecker builds a push using that commit's own pipeline
config, so the merge publishes nothing and `:latest` stays frozen at the current server build.
`pull: always` therefore keeps pulling exactly what runs today. Pinning is optional insurance.

- [ ] 1.1 OPTIONAL — tag the published image immutably (e.g. `:pre-split`) as belt-and-braces. Needs `read:packages`/`write:packages` scope, which the current token lacks. Not a merge blocker.
- [ ] 1.2 OPTIONAL — point the homelab stack at that tag instead of `latest`. Only meaningful if 1.1 is done.
- [ ] 1.3 Verify after merge that the running container is untouched and `/wp` still serves — the actual safety check
- [x] 1.4 Confirm `sync`, `store`, `list`, and `history` are unused — **verified**: the local store file is never created unless one of them runs, and it does not exist
- [x] 1.5 Confirm the local store holds nothing unique — **verified**: `~/.local/share/secretctl/cache.db` does not exist, so there is no data to migrate

## 2. Remove the server

- [x] 2.1 Delete `cmd/serve.go` and `cmd/certs.go`
- [x] 2.2 Delete `internal/server/` (including the woodpecker package — it lives in its own service now)
- [x] 2.3 Delete `internal/auth/`, `internal/middleware/`, `internal/pki/`
- [x] 2.4 Delete `internal/notify/` (already has zero importers)

## 3. Remove storage and sync

- [x] 3.1 Delete `internal/store/` — sqlitestore, encstore, pgstore, httpstore, and the shared interface
- [x] 3.2 Delete `internal/sync/` and the syncstore wrapper
- [x] 3.3 Delete `internal/crypto/` (its only consumers were the cache and the encrypted store)
- [x] 3.4 Delete `internal/rotation/` — the engine and scheduler were never wired to a working provider
- [x] 3.5 Delete `cmd/store.go`, `cmd/sync.go`, `cmd/list.go`, `cmd/history.go`, `cmd/rotate.go`
- [x] 3.6 Delete `cmd/put.go`, `cmd/patch.go`, `cmd/delete.go`, `cmd/tree.go` write paths, `cmd/writer_resolve.go`

## 4. Remove the cache

- [x] 4.1 Delete `internal/cache/`
- [x] 4.2 Delete `internal/provider/cached.go` and its tests — `WrapWithCache`, `StaleWarnFunc`, and the stale-fallback path
- [x] 4.3 Delete `cmd/warn.go` (stale-cache warnings have no source now)
- [x] 4.4 Remove the cache-wiring block and `cachePassphrase` from `cmd/providers.go`
- [x] 4.5 Verify no code path can serve a previously-read value

## 5. Make providers read-only

- [x] 5.1 Remove the `Writer` interface, `PutRequest`, `PatchRequest`, `DeleteRequest`, and `CacheKey` from `internal/provider/provider.go`
- [x] 5.2 Remove `Put`/`Patch`/`Delete`/`Supports` from all 7 providers (vault, gcp, aws, github, gitlab, k8s, generic)
- [x] 5.3 Remove `Rotate`/`Revoke` from the interface and implementations — no caller remains
- [x] 5.4 Delete provider write tests and their fixtures; keep every read/list test
- [x] 5.5 Reduce `cmd/get.go` to its provider-reading form: `--field` required, `--local` and the store path removed

## 6. Shrink configuration

- [x] 6.1 Reduce `config.Config` to the provider list; delete the Server, Auth, Store, Crypto, Notify, Remote, Cache, and Woodpecker structs
- [x] 6.2 Remove `--offline` / `SECRETCTL_OFFLINE` and `effectiveOffline`
- [x] 6.3 Ensure unknown/legacy config sections are ignored rather than fatal, so an un-migrated file still loads
- [x] 6.4 Add a test loading a legacy config (with `remote`, `store`, `crypto` sections) and asserting it parses and is ignored

## 7. Dependencies and build

- [x] 7.1 `go mod tidy`; confirm `mattn/go-sqlite3`, `jackc/pgx`, `go-chi/chi`, and `yaronf/httpsign` are gone
- [x] 7.2 Confirm the module builds with `CGO_ENABLED=0` and the binary is statically linked
- [x] 7.3 Update the Dockerfile if one is still warranted, or delete it — a CLI is installed with `go install`

## 8. Pipeline

The Woodpecker pipeline is removed outright for the duration of this refactor, rather than trimmed.
A direct push to master would still trigger it, and there is nothing left for it to gate: no image
is published and no service is deployed.

- [x] 8.1 Delete `.woodpecker/` entirely — no build, no deploy, no service matrix
- [x] 8.2 Run the full suite locally instead: `go build`, `go vet`, `gofmt`, `go test`
- [x] 8.3 Install and run `golangci-lint` locally, since nothing else runs it now. It caught 13 orphaned write-path helpers (`parseWriteResponse`, `fetchCurrentVersion`, `apiBase`, …) that the compiler accepts but which were dead once the write verbs went.
- [ ] 8.4 FOLLOW-UP — restore a minimal pipeline (test/fmt/lint) once the refactor settles. Until then lint and tests are local-only, which is a real gap: nothing stops an unlinted push.

## 9. Verify the client still works

- [x] 9.1 Full test suite green (14 packages); `gofmt`, `go vet`, `golangci-lint` all clean
- [x] 9.2 A real Vault template resolves end to end — verified through the hook rewrite against live Vault
- [x] 9.3 A real GCP template resolves end to end — verified against live GCP Secret Manager
- [x] 9.4 The leak guard still refuses to print a secret — confirmed: inline-code and echo forms are blocked, script-file arguments are allowed
- [x] 9.5 `provider list` / `provider validate`, `tree`, and `get` all work against live backends
- [x] 9.6 Confirm the command surface has no `serve`, `store`, `sync`, `put`, `patch`, `delete`, `list`, `history`, or `rotate` — verified, and no `--offline` flag
- [x] 9.7 Rebuilt and installed to `~/.local/bin`; the hook rewrite path works in real shell commands. Binary shrank 36.3 MB → 17.8 MB.
- [x] 9.8 Fixed stale help text left by the removals: the root command still advertised "rotation, encrypted storage, cross-client sync", and `tree` referenced the deleted `list` command

## 10. Wrap-up

- [x] 10.1 Update the README to describe a client, not a hub
- [x] 10.2 Remove `remote.*` from the laptop config file — done; backup at `~/.config/secretctl/config.yaml.pre-strip.bak`. The file is now `providers:` only, and was verified loading correctly *before* the edit too, since legacy sections are ignored.
- [x] 10.3 Update the relevant memory docs — `provider-architecture` rewritten (it described the 7-method interface, Writer, stores and cache, all now gone); `architecture-pivot` status updated
- [x] 10.4 Hostname is now free — the store layer and `remote.*` are gone, so `/wp` is its only remaining consumer; recorded in memory
