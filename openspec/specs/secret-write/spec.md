# secret-write Specification

## Purpose

`secretctl put` and `secretctl delete` change secrets in Vault KV v2 and GCP Secret Manager without the value passing through the caller: values are generated, copied from another reference or read from stdin, and output names only references, actions and versions.

## Requirements

### Requirement: Writes are limited to providers that implement them

secretctl SHALL write only through providers implementing the optional writer interface. Only the vault and gcp providers SHALL implement it. `put` and `delete` SHALL accept the template reference syntax without braces; the whole argument SHALL be exactly one reference. A vault ref SHALL have a non-empty mount and path, with no empty, `.` or `..` segment and no `?` or `#`.

#### Scenario: Provider without write support
- **WHEN** `put` or `delete` is run with a ref whose provider does not implement writes
- **THEN** the command fails with "provider X does not support writes" and nothing is written

#### Scenario: Invalid reference
- **WHEN** the argument is not a valid reference
- **THEN** the command fails naming the argument

### Requirement: Put takes its value from exactly one source

`secretctl put <ref>` SHALL require exactly one of `--generate`, `--from <ref>` and `--stdin`. It SHALL NOT accept the value as a command-line argument. `--generate` SHALL use `crypto/rand` with `--length` (default 32, 1 to 4096) and `--charset` (`alnum` default, `hex`, `base64url`). `--stdin` SHALL read at most 64 KiB, trim one trailing `\n` or `\r\n` (never a lone `\r`) and refuse an empty value. The value SHALL be held in protected memory. `--create` SHALL be rejected for vault refs.

#### Scenario: No source or several sources
- **WHEN** zero or more than one source flag is given
- **THEN** the command fails and nothing is written

#### Scenario: Generated value
- **WHEN** `put vault:m@p:f --generate --length 20 --charset hex`
- **THEN** a 20 character hex value is written

#### Scenario: Copy from another ref
- **WHEN** `put gcp:proj/s --from vault:m@p:f`
- **THEN** the value of the vault ref is written and not printed

#### Scenario: Empty stdin
- **WHEN** `--stdin` receives only a newline or nothing
- **THEN** the command fails and nothing is written

### Requirement: Put refuses to overwrite and supports dry-run

`put` SHALL NOT replace an existing value unless `--overwrite` is given. With `--dry-run` it SHALL run the same existence checks and flag checks as the real run, report the action, and write nothing.

#### Scenario: Existing value without overwrite
- **WHEN** the vault field or the gcp secret's enabled latest version already exists and `--overwrite` is absent
- **THEN** the command fails with a message naming `--overwrite` and nothing is written

#### Scenario: Unsafe vault target
- **WHEN** a vault ref has an empty mount or path, a `.` or `..` segment, or `?` or `#`
- **THEN** the command fails and no request is sent

#### Scenario: Dry run
- **WHEN** `--dry-run` is given
- **THEN** the output starts with "dry-run: would" and no write request is sent

### Requirement: Output and errors never contain values

Output of `put` and `delete` SHALL contain only refs, key names, versions and counts. Errors SHALL NOT include backend response text that may echo input.

#### Scenario: Successful put
- **WHEN** a put succeeds
- **THEN** stdout shows the ref, the action and the version, and not the value or any part of it

#### Scenario: Backend echoes input in an error
- **WHEN** the backend rejects a write with a body or message containing the value
- **THEN** the returned error does not contain the value

### Requirement: Vault put is check-and-set and verified

For vault, `put` SHALL require a field, keep all other fields, and write with `options.cas` equal to the current version (0 for a path that does not exist, the recorded version for a soft-deleted latest version). After writing it SHALL read the field back and compare it in memory. A mismatch or failed read-back SHALL fail the command, and the error SHALL name the version that was written.

#### Scenario: Other fields preserved
- **WHEN** a field is put into a secret with other fields
- **THEN** the new version holds all old fields plus the new one

#### Scenario: Concurrent change
- **WHEN** Vault rejects the write because the cas version no longer matches
- **THEN** the command fails with a concurrent-change error

#### Scenario: Read-back mismatch
- **WHEN** the value read back differs from the one written
- **THEN** the command fails and names the written version

#### Scenario: Numeric sibling
- **WHEN** another field holds an integer too large for a float64
- **THEN** the new version holds the same digits

#### Scenario: Soft-deleted latest version
- **WHEN** the latest version is soft-deleted
- **THEN** the write uses that version as cas and the new version holds only the new field; older versions stay restorable

### Requirement: Vault delete removes a field or soft-deletes

For vault, `delete <ref>:field` SHALL write a new version without the field using cas, then verify the field is gone; a missing field SHALL be an error naming it. If the field is the last one, or the ref has no field, the command SHALL require `--force` and soft-delete the latest version. It SHALL NOT destroy versions or delete metadata, and `--destroy` SHALL be rejected for vault refs. `--dry-run` SHALL require `--force` wherever the real run does.

#### Scenario: Remove one field
- **WHEN** `delete vault:m@p:f` and the secret has other fields
- **THEN** a new version without `f` is written and older versions stay restorable

#### Scenario: Last field
- **WHEN** the field is the only one and `--force` is absent
- **THEN** the command fails and nothing changes

#### Scenario: Whole secret
- **WHEN** `delete vault:m@p --force`
- **THEN** the latest version is soft-deleted

### Requirement: GCP put adds a version

For gcp, `put` SHALL add a new secret version. The existence check SHALL read version metadata only, not the value. A missing or empty secret SHALL need `--create`. The new version SHALL be read back and compared, and a failed or mismatched read-back SHALL fail and name the written version. A gcp put SHALL NOT accept a version or field in the ref.

#### Scenario: Missing or empty secret without create
- **WHEN** the secret does not exist or has no versions and `--create` is absent
- **THEN** the command fails and nothing is created

#### Scenario: Latest version disabled or destroyed
- **WHEN** the secret exists and its latest version is disabled or destroyed
- **THEN** a put adds a version without `--overwrite`; the overwrite check is not atomic because GCP has no compare-and-swap

#### Scenario: Version added after create fails
- **WHEN** the secret was created but adding the version failed
- **THEN** the error says the secret was created empty

#### Scenario: Missing secret with create
- **WHEN** `--create` is given
- **THEN** the secret is created, a version is added and verified, and the version number is reported

### Requirement: GCP delete

For gcp, `delete gcp:project/secret:N` SHALL disable version N without `--force`; `--destroy` SHALL destroy it and require `--force`. `delete gcp:project/secret` SHALL delete the whole secret and require `--force`. The version SHALL be numeric. `--dry-run` SHALL check that the secret or version exists and fail if not, and SHALL require `--force` wherever the real run does.

#### Scenario: Disable a version
- **WHEN** `delete gcp:proj/s:3`
- **THEN** version 3 is disabled

#### Scenario: Irreversible forms need force
- **WHEN** `--destroy` or a whole-secret delete is requested without `--force`
- **THEN** the command fails and nothing changes

### Requirement: Failures exit non-zero

`put` and `delete` SHALL exit non-zero on any failure, including a failed read-back, and print no success line.

#### Scenario: Provider error
- **WHEN** the provider returns an error
- **THEN** the command returns the error and prints no success line
