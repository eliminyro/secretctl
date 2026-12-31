## 1. Implementation

- [x] 1.1 HTTP release source in `internal/selfupdate`
- [x] 1.2 Background trigger and detached child

## 2. Tests and docs

- [x] 2.1 Unit tests against a local HTTP server, with no real spawn or GitHub access
- [x] 2.2 README
- [x] 2.3 `gofmt -l .`, `golangci-lint run`, `go vet ./...`, `go test -race ./...`
- [x] 2.4 `openspec validate internal-update --strict`
