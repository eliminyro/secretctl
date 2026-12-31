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
| `put <ref>` | Write a value to vault or gcp (never printed) |
| `delete <ref>` | Remove a vault field or version, or a gcp version or secret |
| `tree [path]` | Recursively list what a provider holds |
| `provider list` / `provider validate` | Show configured providers, check reachability |
| `ssh --key <ref>` | SSH using an ephemeral key from a provider |
| `update` | Install the latest release, see [Install](#install) |

`get` and `exec` accept the same reference syntax; `get` takes it without the braces:

```bash
secretctl get vault:mount@path:field
secretctl get gcp:project/secret-name
```

Prefer `exec` when feeding a secret to a command — it keeps the value out of your shell history and
terminal scrollback.

### Writing secrets

`put` and `delete` work on vault (KV v2) and gcp only, with the same reference syntax as `get`.
Output lists refs, versions and counts, never values. Vault write errors carry no response body, and GCP errors are
reduced to the status code.

`put` takes the value from exactly one source. It is never a command-line argument.

```bash
secretctl put vault:mount@path:field --generate --length 40 --charset hex   # alnum (default), hex, base64url
secretctl put gcp:project/secret --from vault:mount@path:field --create
printf %s "$VALUE" | secretctl put vault:mount@path:field --stdin --overwrite
```

- `--generate` takes `--length` 1-4096 (default 32). `--stdin` reads up to 64 KiB and trims one trailing `\n` or `\r\n`.
- An existing value is replaced only with `--overwrite`. `--dry-run` reports and writes nothing.
- vault: the ref needs a field. Other fields are kept. The write uses check-and-set, so a concurrent
  change fails the command. The field is read back and compared; a mismatch fails and the error names the written
  version. Putting onto a soft-deleted latest version writes a version with only the new field; older versions stay
  restorable.
- gcp: adds a new version. A missing or empty secret needs `--create`. A secret whose latest version is disabled or
  destroyed accepts a put without `--overwrite`. The overwrite check is not atomic, because GCP has no
  compare-and-swap. The version is read back; a failure names the written version.

```bash
secretctl delete vault:mount@path:field         # new version without the field; old versions restorable
secretctl delete vault:mount@path --force       # soft-delete the latest version
secretctl delete gcp:project/secret:3           # disable version 3
secretctl delete gcp:project/secret:3 --destroy --force
secretctl delete gcp:project/secret --force     # delete the whole secret
```

Removing the last field of a vault secret also needs `--force` and soft-deletes the latest version.
`--dry-run` checks the same flags as the real run, so `--force` is still required, and it fails if the target does
not exist. `--destroy` and `--create` are rejected on vault refs.
Vault versions are never destroyed. The vault AppRole policy and the GCP account need write access.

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

Releases carry one static binary per platform (`secretctl_<os>_<arch>`) and `checksums.txt`. The
repository is private, so installing and updating go through a logged-in
[`gh`](https://cli.github.com) CLI. First install, here for macOS on Apple silicon:

```bash
gh release download --repo github.com/eliminyro/secretctl --pattern secretctl_darwin_arm64 --output secretctl
chmod +x secretctl && mv secretctl ~/.local/bin/
```

`secretctl update` installs the latest release over the running binary. To update from a Claude Code
`SessionStart` hook, use:

```bash
secretctl update --scheduled
```

It checks at most once a day, skips releases younger than 3 hours, does nothing when
`secretctl version` reports `dev`, prints a line only when it installed something, and always exits 0.
