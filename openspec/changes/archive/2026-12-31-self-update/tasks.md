## 1. Implementation

- [x] 1.1 `internal/selfupdate`: lookup and download through `gh`, verification, atomic replacement, throttle
- [x] 1.2 `update` and `update --scheduled` commands
- [x] 1.3 Version from build info for `go install` builds
- [x] 1.4 Publish step in the release pipeline

## 2. Tests and docs

- [x] 2.1 Unit tests for selfupdate and the command
- [x] 2.2 README install and update
- [x] 2.3 `gofmt -l .`, `golangci-lint run`, `go vet ./...`, `go test -race ./...`, four cross-builds
- [x] 2.4 `openspec validate self-update --strict`
