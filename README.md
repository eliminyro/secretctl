# secretctl

A command-line client that resolves secret references and runs commands with the values injected.
No daemon, no database, no local copies of your secrets.

## What it does

Write a reference inline in any command and secretctl substitutes the value at run time:

```bash
secretctl exec -- curl -H 'Authorization: Bearer {{vault:mount@path:field}}' https://api.example
secretctl exec -- psql "postgres://user:{{vault:mount@db:password}}@localhost/mydb"
```

The value is fetched when the command runs. secretctl keeps it in memory and does not write it to
disk. The program it runs gets the value wherever you put the reference: in an argument, it is visible
in `ps` while that program runs. Reads always reach the provider — nothing is cached, so a rotated secret takes effect
immediately and a provider outage is an error rather than a silently stale value.

## Commands

| Command | Purpose |
|---|---|
| `exec -- <cmd>` | Resolve templates in `<cmd>` and run it |
| `get <ref>` | Fetch and print one value |
| `put <ref>` | Write a value to vault or gcp (never printed) |
| `delete <ref>` | Remove a vault field or version, or a gcp version or secret |
| `tree --provider <name> [path]` | Recursively list what a provider holds |
| `provider list` / `provider validate <name>` | Show configured providers, check reachability |
| `ssh --key '{{<ref>}}' [--] <ssh args>...` | SSH using an ephemeral key from a provider; `--` goes before ssh options |
| `update` | Install the latest release now, see [Updates](#updates) |

`get` and `exec` accept the same reference syntax; `get` takes it without the braces:

```bash
secretctl get vault:mount@path:field
secretctl get gcp:project/secret-name
```

Prefer `exec` when feeding a secret to a command — it keeps the value out of your shell history and
terminal scrollback.

### SSH

```bash
secretctl ssh --key '{{vault:mount@path:private_key}}' -- -p 2222 user@host
```

The key is never written to disk. secretctl serves it to `ssh` from an agent on a private socket,
which only lists the key and signs with it, and lasts as long as `ssh` runs. secretctl exits with
the status of `ssh`, or 255 when a signal ended it.

- A key with a passphrase is not supported.
- Your default key files are not used. Keys named by `IdentityFile` in your ssh config are still
  tried after the fetched one.
- Agent forwarding is off unless `-A` is given, whatever your ssh config says. With `-A` the remote
  side can use the key while you are connected.
- A jump host (`-J`) is logged in to with your own ssh config and keys, not the fetched key. With
  `ControlPersist`, the shared connection stays open after secretctl ends.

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

### How `exec` treats a value

A value is always one piece of text: it is never split into words, expanded, matched as a pattern or
run as shell code, so spaces, quotes, `$` and newlines need no extra quoting.

A reference may stand alone or inside a word, quoted or not, in:

- an argument of a command, but not the command name
- the value of an assignment, also with `export`, `declare`, `local`, `readonly` and `typeset`
- a heredoc or here-string
- the list of a `for … in`

Anywhere else the command is refused before anything runs. Put the value in a variable first, with
`NAME=` in front of the reference, and use `"$NAME"` there. The variable follows normal shell rules, so
quote it.

Two kinds of argument, list word or array element are refused too:

- with an unquoted `*`, `?` or `[` (a file name pattern), such as a URL with a query: quote the word, as a backslash is not enough
- with an unquoted brace expansion: quote the braces or write the words out

A shell started by the command parses its own command line again, so there the value still needs
quoting, as in `docker run image sh -c '…'` or `ansible host -m shell -a '…'`. `eval`, `trap` and
`alias` also parse text again, and the leak guard refuses them.

A value that starts with `-` is still an option to the program; use `--` or a prefix where that
matters. A value with a NUL byte or invalid UTF-8 cannot be used in `exec`.

Errors from the leak guard, parsing and lookup carry no value. Messages of the shell interpreter and
of the programs that run are their own, except that in a script that holds a reference, a redirect to a
file that cannot be opened names no path.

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
    config:
      project_id: my-project # for `tree` and `provider` only; references name their project
```

Supported provider types: `vault`, `gcp`, `aws`, `github`, `k8s`. References (`exec`, `ssh`, `get`)
and writes (`put`, `delete`) work with `vault` and `gcp` only. `aws`, `github` and `k8s` work with
`tree` and `provider` only. Credentials need write access only for `put` and `delete`.

Settings under `config:` for the last three:

- `aws`: `region` (or `AWS_REGION` / `AWS_DEFAULT_REGION`), `access_key_id` and `secret_access_key` (or `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY`); optional `endpoint`.
- `github`: `token` and `owner`. `tree --provider github` needs a path: a repository name, or `org` for organization secrets.
- `k8s`: all optional: `kubeconfig` (default `$KUBECONFIG`, then `~/.kube/config`), `context`, `namespace`.

Where a command takes a provider `<name>`, give its type, such as `vault`.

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
token" or "permission denied", secretctl logs in again once per process and retries the request, reads and writes alike. Other
errors are returned as they are.

## Leak guard

When a script holds a reference, `exec` checks every command in it, with or without a reference,
before looking anything up, and runs the script only if all pass. The program a command runs, without its directory, must be one of:

```
curl wget kubectl helm ansible ansible-playbook ansible-vault docker podman sshpass scp rsync
psql mysql mongosh redis-cli openssl htpasswd aws gcloud az terraform tofu vault consul gh glab
git npm pip go cargo python python3 node deno bun ruby perl php
```

Everything else is refused, including `echo`, `cat`, `env`, `eval`, `sh`, `select` and shell functions. To
filter or pipe a result, pipe the output of `secretctl exec` onward.

- The program name must be written out, without variables, substitutions, braces or file patterns.
- Behind `sudo`, `timeout`, `nohup`, `docker exec`, `docker compose exec` (also `podman`) and
  `kubectl exec`, the command they run is checked the same way. For `kubectl exec` it is what
  follows `--`, which must be there; options after `exec` are not checked.
- Before that command, an option the guard does not know, an unquoted variable or substitution, a
  file pattern, braces or a subcommand that is not written out is refused.
- `docker run`, `docker compose run`, `kubectl run` and `kubectl debug` are checked as `docker` and
  `kubectl`.
- Code on the command line is refused: `python -c`, `node -e`/`-p` (also `bun`), `bun exec`, `bun repl`,
  `deno eval`, `ruby -e`, `perl -e`/`-E`, `php -r`/`-B`/`-R`/`-E` and their long forms. Running a
  script file is allowed. An unquoted variable, substitution or pattern up to the script name is
  refused, as is an unknown `deno` option before the subcommand.
- `declare`, `typeset`, `export`, `readonly` and `local` may set variables but not print them.
- The message of `${NAME:?message}` must be plain text, and the target of `>&` and `<&` written out.

A script that runs no command is allowed unless it breaks one of the rules above. The guard catches mistakes and is not a sandbox: an allowed
program can still print what it is given.

## Install

Releases carry one static binary per platform (`secretctl_<os>_<arch>`, for `darwin` and `linux` on
`amd64` and `arm64`) and `checksums.txt`. For macOS on Apple silicon:

```bash
base=https://github.com/eliminyro/secretctl/releases/latest/download
curl -fsSLO "$base/secretctl_darwin_arm64"
curl -fsSLO "$base/checksums.txt"
grep ' secretctl_darwin_arm64$' checksums.txt | shasum -a 256 -c &&
  mkdir -p ~/.local/bin &&
  install -m 755 secretctl_darwin_arm64 ~/.local/bin/secretctl
```

On Linux use the matching file name and `sha256sum -c` in place of `shasum -a 256 -c`.

With a Go toolchain, `go install github.com/eliminyro/secretctl@latest` works too.

## Updates

**secretctl replaces its own binary with newer releases.** When you run a command, it checks GitHub
at most once a day, in the background, without delaying or changing the command. A release is
installed once it is at least 3 hours old, after its checksum and reported version are verified. The
next run uses the new version, and `secretctl version` shows which one that is. If a release is
withdrawn, the latest remaining one is installed, even when it is older.

`secretctl update` installs the latest release right away and prints what it did, or why it could
not.

Builds for which `secretctl version` reports `dev` never check on their own.

Updates need the binary's directory and your cache directory to be writable by you.
`secretctl --debug <command>` shows why a check did not start or how the last one ended.
