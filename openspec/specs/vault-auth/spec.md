# vault-auth Specification

## Purpose
How the vault provider authenticates to Vault: AppRole login with a cached client token.

## Requirements

### Requirement: Vault authenticates through AppRole only

The vault provider SHALL authenticate only through AppRole. The credentials file SHALL be read when a vault template is first resolved, so commands that use no vault template work without it. It SHALL NOT use config `token`, `VAULT_TOKEN` or `~/.vault-token`. The credentials file SHALL be `SECRETCTL_VAULT_APPROLE_FILE` when set, otherwise `~/.config/secretctl/vault-approle.json`, and SHALL hold `role_id` and `secret_id`. A missing or invalid credentials file SHALL be an error that names the path and does not contain any credential.

#### Scenario: Login with AppRole
- **WHEN** a template resolves through the vault provider and no valid cached token exists
- **THEN** secretctl logs in with `POST /v1/auth/approle/login` and reads with the returned client token

#### Scenario: Other token sources ignored
- **WHEN** `VAULT_TOKEN` is set or `~/.vault-token` exists
- **THEN** neither is used

#### Scenario: Credentials file missing
- **WHEN** the credentials file does not exist and a vault template is resolved
- **THEN** resolution fails with an error naming the file path

#### Scenario: Credentials file not needed
- **WHEN** a command resolves no vault template
- **THEN** the missing credentials file is not an error

### Requirement: AppRole token cache

secretctl SHALL cache the AppRole client token and its expiry, together with the vault addr and a SHA-256 of the `role_id`, in `~/.cache/secretctl/vault-approle-token.json` (file mode 0600, directory mode 0700 enforced on an existing directory, written atomically). This is the only secret secretctl writes to disk. A cache for another addr or role SHALL be ignored. The token in use SHALL be kept in memory for the rest of the process. The cached token SHALL be reused until 60 seconds before expiry. When Vault rejects the cached token with 403 "invalid token" or "permission denied", secretctl SHALL log in again and retry the request, at most once per process. Errors SHALL NOT contain any token.

#### Scenario: Cache reused
- **WHEN** a second process starts while the cached token has more than 60 seconds left
- **THEN** no login request is made

#### Scenario: Cache refreshed
- **WHEN** the cached token expires within 60 seconds
- **THEN** secretctl logs in and replaces the cache

#### Scenario: Rejected cached token
- **WHEN** Vault answers 403 "invalid token" to the cached token
- **THEN** secretctl logs in once, retries the read, and returns the error if it fails again; a failed login is reported together with the 403

#### Scenario: Other errors not retried
- **WHEN** a read fails with another status, or a 403 without "invalid token" or "permission denied"
- **THEN** no new login is made
