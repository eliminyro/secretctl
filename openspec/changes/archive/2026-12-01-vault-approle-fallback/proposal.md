## Why

The vault provider read its token from `~/.vault-token`, which holds an 8 hour login. After it expired every template failed with 403 until the operator logged in again.

## What changes

- The vault provider authenticates only through AppRole, using a long-lived credentials file.
- Config `token`, `VAULT_TOKEN` and `~/.vault-token` are no longer used.
- The AppRole client token is cached on disk (the one exception to "no secrets on disk") until shortly before it expires, and replaced by one new login when Vault rejects it.

## Impact

- `internal/provider/vault`: AppRole login, token cache, single re-login.
- `cmd/providers.go`: builds the AppRole authenticator.
- README: AppRole credentials file and cache.
