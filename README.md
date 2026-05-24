# secretctl

## Woodpecker Secret Extension

secretctl can act as an external secret source for [Woodpecker CI](https://woodpecker-ci.org/).
When enabled, `POST /wp` implements the
[Woodpecker Secret Extension protocol](https://woodpecker-ci.org/docs/usage/extensions/secret-extension):
secretctl looks up secrets in a configured Vault provider using the path
convention `<prefix>/<owner>/<repo>/<key>` and returns matching values to the
Woodpecker server.

### Config

```yaml
providers:
  - name: myvault
    type: vault
    config:
      addr: https://vault.example.com

woodpecker:
  enabled: true
  server_url: https://woodpecker.example.com
  vault_provider: myvault       # must match a name in providers[]
  path_prefix: ci               # mount-only form (recommended)
  # path_prefix: kv/woodpecker  # legacy mount + sub-path form (still supported)
```

If `woodpecker.enabled: true` is set but `server_url` or `vault_provider` is
missing — or `vault_provider` does not match a registered provider — secretctl
fails at startup with a clear error rather than at request time.

### Vault layout

The `path_prefix` is the Vault location under which per-owner / per-repo
secrets live. Two forms are supported:

- **Mount-only** (recommended): `path_prefix: ci`. Secrets live at
  `ci/<owner>/[<repo>/]<name>`. Use this when the mount is dedicated to CI
  secrets — easier per-mount ACL policies, cleaner separation.
- **Mount + sub-path** (legacy): `path_prefix: kv/woodpecker`. Secrets live at
  `kv/woodpecker/<owner>/[<repo>/]<name>`. Use this when sharing a mount with
  non-CI data.

Each non-directory entry under the repo path becomes one secret returned to
Woodpecker:

```
ci/acme/web/db_password
ci/acme/web/api_token
```

For the example above secretctl returns `db_password` and `api_token` to any
pipeline running in repo `acme/web`. If the repo path is empty or does not
exist, secretctl responds with `204 No Content` and Woodpecker falls back to
its own resolution chain.

Org-level secrets at `<prefix>/<owner>/<name>` are merged with repo-level
ones; repo-level wins on name collisions.

### Woodpecker server registration

Register secretctl as the global secret-extension endpoint on the Woodpecker
server:

```
WOODPECKER_SECRET_EXTENSION_ENDPOINT=https://secretctl.eliminyro.me/wp
```

Requests are authenticated via
[RFC 9421 HTTP Message Signatures](https://datatracker.ietf.org/doc/html/rfc9421)
(ed25519, signed components `@request-target` + `content-digest`, key id
`woodpecker-ci-extensions`). secretctl fetches Woodpecker's public key from
`GET <server_url>/api/signature/public-key` on first use and caches it for the
process lifetime. The `/wp` endpoint is mounted at the router root with only
the signature middleware in front of it — bearer-token / OIDC auth does
**not** apply.

### Security caveat

External-extension secrets are **not** log-masked by Woodpecker the way native
repo secrets are. Native secrets show up as `***` in pipeline logs; values
served via the secret-extension API do not get the same treatment. Treat any
value served via `/wp` as potentially log-exposable inside pipeline output —
prefer short-lived tokens, scoped credentials, and Vault leases over
long-lived static secrets where possible.
