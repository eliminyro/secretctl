## Context

`get` and `exec` resolve vault and gcp template refs through the read-only `provider.Provider`. The gcp provider's client interface already lists the write calls. The vault provider is a raw HTTP client with AppRole auth.

Constraint: the caller must never see a value. Output carries refs, key names, versions and counts only, and errors carry no backend response text that could echo input.

## Goals / Non-Goals

**Goals:** create, update and remove secrets in vault and gcp without a value reaching stdout, stderr, argv or shell history; safe against concurrent change (vault cas); verified writes.

**Non-Goals:** other providers; destroying Vault versions or metadata; showing values; rotation policies; gcp fields (JSON patching inside a secret).

## Decisions

- **Separate `Writer` interface** rather than methods on `Provider`. Providers that cannot write stay unchanged; commands type-assert and fail with "provider X does not support writes".
- **Ref syntax reuses `template.Parse`** with braces added around the argument, as `get` does. `put` for vault requires a field; for gcp it rejects a version.
- **Value sources are flags, never an argument.** `--generate`, `--from`, `--stdin`: exactly one. The value is placed in a `memguard.SecureBytes` immediately and passed to the provider in `PutRequest`. Temporary byte slices are wiped. JSON encoding for Vault and the `--from` fetch necessarily create heap copies; this matches how `exec` handles resolved values.
- **Generation** uses `crypto/rand` with rejection sampling, so every character is equally likely. Charsets: alnum, hex, base64url. Length 1 to 4096.
- **Vault put** reads the secret, sets one field, writes all fields with `options.cas` set to the current version (0 for a new path). A soft-deleted latest version answers 404 but still reports its version, which is used as the cas value. The field is read back and compared in memory with a constant-time compare.
- **Vault delete of a field** writes a new version without the field (old versions stay restorable). Removing the last field, or deleting without a field, soft-deletes the latest version (`DELETE data/<path>`) and needs `--force`. Destroy and metadata deletes are not offered.
- **Vault write errors never include the response body.** A 400 containing "check-and-set" becomes a fixed concurrent-change message; other statuses report only the code.
- **GCP put** probes `latest`: success means an existing value; NotFound means the secret is missing or empty (needs `--create`; `AlreadyExists` on create is tolerated so an empty secret still works); FailedPrecondition (disabled latest) counts as not existing, but the secret exists. The new version is read back and compared.
- **GCP errors are reduced to the gRPC status code**, because Secret Manager messages may echo request content.
- **GCP delete** takes a numeric version only (aliases like `latest` are refused, so the target is unambiguous). Disable needs no `--force`; destroy and whole-secret delete do.
- **Dry-run is handled inside providers**, after the same existence checks, so it reports what a real run would do.

## Risks / Trade-offs

- Vault KV v2 cas makes a concurrent change fail the put instead of being lost; the user retries.
- Read-back doubles reads on every put. Accepted for the guarantee.
- The agent role needs write policies on Vault and GCP; denial surfaces as an auth error.
