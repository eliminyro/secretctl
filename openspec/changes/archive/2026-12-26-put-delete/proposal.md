## Why

secretctl only reads. An AI agent that runs it must never see secret values, so it cannot create, rotate or remove secrets today without a human pasting values into another tool. Writes through secretctl keep values inside the process: generated, copied from another ref, or read from stdin, and never printed.

## What Changes

- New `secretctl put <ref>` command: writes one value to Vault KV v2 or GCP Secret Manager from exactly one source (`--generate`, `--from`, `--stdin`). Refuses to overwrite without `--overwrite`; `--dry-run` writes nothing.
- New `secretctl delete <ref>` command: removes a Vault field or latest version, or disables/destroys a GCP version or deletes a GCP secret. Irreversible forms need `--force`.
- New optional `provider.Writer` interface, implemented by the vault and gcp providers only. Other providers reject writes.
- A new `internal/generate` package for random values.
- README documents both commands.

## Capabilities

### New Capabilities

- `secret-write`: the `put` and `delete` commands, their value sources, safety flags, output rules and per-provider behaviour.

### Modified Capabilities

None. The earlier "read-only providers" goal in `strip-to-client` is narrowed: the Provider read interface is unchanged, writes live in a separate optional interface.

## Impact

- New files: `cmd/put.go`, `cmd/delete.go`, `cmd/write.go`, `internal/generate/`, `internal/provider/vault/write.go`, `internal/provider/gcp/write.go`.
- `internal/provider/provider.go` gains `Writer`, `PutRequest`, `DeleteRequest`, `WriteResult`.
- `go.mod`: `google.golang.org/grpc` becomes a direct dependency (status codes for Secret Manager errors).
- The Vault AppRole policy and the GCP service account need write permissions for these commands to work; no code change.
