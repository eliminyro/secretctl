# secretctl

A command-line client that resolves secret references and runs commands with the values injected.
No daemon, no database, no local copies of your secrets.

## What it does

Write a reference inline in any command and secretctl substitutes the value at run time:

```bash
secretctl exec -- curl -H 'Authorization: Bearer {{vault:mount@path:field}}' https://api.example
secretctl exec -- psql "postgres://user:{{vault:mount@db:password}}@localhost/mydb"
```

The value is fetched when the command runs, lives only in process memory, and is never written to
disk. Reads always reach the provider — nothing is cached, so a rotated secret takes effect
immediately and a provider outage is an error rather than a silently stale value.

## Commands

| Command | Purpose |
|---|---|
| `exec -- <cmd>` | Resolve templates in `<cmd>` and run it |
| `get <ref>` | Fetch and print one value |
| `tree [path]` | Recursively list what a provider holds |
| `provider list` / `provider validate` | Show configured providers, check reachability |
| `ssh --key <ref>` | SSH using an ephemeral key from a provider |

`get` and `exec` accept the same reference syntax; `get` takes it without the braces:

```bash
secretctl get vault:mount@path:field
secretctl get gcp:project/secret-name
```

Prefer `exec` when feeding a secret to a command — it keeps the value out of your shell history and
terminal scrollback.

## Reference syntax

| Form | Meaning |
|---|---|
| `{{vault:mount@path:field}}` | One field of a Vault KV v2 secret |
| `{{vault:mount@path}}` | All fields, as JSON |
| `{{gcp:project/secret}}` | GCP Secret Manager, latest version |
| `{{gcp:project/secret:version}}` | GCP Secret Manager, specific version |

## Configuration

`~/.config/secretctl/config.yaml`, and it is only a provider list:

```yaml
providers:
  - name: vault
    type: vault
    config:
      addr: https://vault.example.com
      # authenticates through AppRole, see "Vault tokens"
  - name: gcp
    type: gcp
```

Supported provider types: `vault`, `gcp`, `aws`, `github`, `gitlab`, `k8s`, `generic`. All are
read-only — secretctl cannot write, patch, or delete provider state, so the credentials it uses can
be scoped read-only.

Sections from older versions (`server`, `store`, `cache`, `remote`, …) are ignored rather than
rejected, so an existing config file keeps working untouched.

### Vault tokens

The vault provider authenticates with AppRole only. The config `token`, `VAULT_TOKEN` and
`~/.vault-token` are not used.

Credentials come from a JSON file `{"role_id": "...", "secret_id": "..."}`. The path is
`SECRETCTL_VAULT_APPROLE_FILE`, or `~/.config/secretctl/vault-approle.json` when unset. A missing
file is an error that names the path; it only matters when a vault template is resolved.

secretctl logs in with `POST /v1/auth/approle/login` and caches the client token in
`~/.cache/secretctl/vault-approle-token.json` (file mode 0600, directory 0700). The cached token is
reused until 60 seconds before it expires. If Vault rejects the cached token with 403 "invalid
token" or "permission denied", secretctl logs in again once per process and retries the read. Other
errors are returned as they are.

## Leak guard

Commands whose only effect would be to print a resolved secret are refused. This is deliberate:
resolving a secret so it can be echoed defeats the point of resolving it at run time. Feed secrets
to programs that consume them, not to your terminal.

## Install

```bash
go install github.com/eliminyro/secretctl@latest
```

Builds with `CGO_ENABLED=0`; the binary is statically linked and has no database or system library
dependencies.
