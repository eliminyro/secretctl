## 1. Implementation

- [x] 1.1 AppRole login, token cache and single re-login in `internal/provider/vault`
- [x] 1.2 Build the AppRole authenticator in `cmd/providers.go`
- [x] 1.3 Tests (httptest, temp HOME)
- [x] 1.4 README section

## 2. Checks

- [x] 2.1 `gofmt -l .`, `golangci-lint run`, `go test -race ./...`
- [x] 2.2 `openspec validate --specs --strict`
