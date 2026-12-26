## 1. Providers

- [x] 1.1 Add `Writer`, `PutRequest`, `DeleteRequest`, `WriteResult` to `internal/provider`
- [x] 1.2 Vault: put with cas and read-back, field delete, soft-delete, scrubbed write errors
- [x] 1.3 GCP: put with `--create`, read-back, disable/destroy/delete, status-code-only errors
- [x] 1.4 `internal/generate` with alnum, hex, base64url

## 2. Commands

- [x] 2.1 `put` with `--generate/--length/--charset`, `--from`, `--stdin`, `--overwrite`, `--create`, `--dry-run`
- [x] 2.2 `delete` with `--force`, `--destroy`, `--dry-run`
- [x] 2.3 Shared ref parsing and writer lookup

## 3. Tests and docs

- [x] 3.1 Unit tests for generate, vault (httptest), gcp (mock), cmd (stubs)
- [x] 3.2 README usage for `put` and `delete`
- [x] 3.3 `gofmt -l .`, `golangci-lint run`, `go test -race ./...`, `govulncheck ./...`
- [x] 3.4 `openspec validate put-delete --strict`
