## ADDED Requirements

### Requirement: Resolve secret templates and execute commands

secretctl SHALL resolve `{{vault:...}}`, `{{gcp:...}}`, and other provider templates embedded in a shell command, then execute that command with the resolved values. Resolved secrets SHALL live only in process memory for the lifetime of the command and SHALL NOT be written to disk. The one exception is the Vault AppRole client token, cached with file mode 0600 (see the vault-auth capability).

#### Scenario: Template resolved and command run
- **WHEN** `secretctl exec -- curl -H 'Authorization: Bearer {{vault:mount@path:field}}' https://api.example`
- **THEN** the field is fetched from the provider and the command runs with the value substituted, without the value appearing on disk

#### Scenario: Resolution failure aborts before execution
- **WHEN** a template names a path or field the provider cannot return
- **THEN** secretctl exits with an error and the command is not executed

### Requirement: Refuse to leak secrets into command output

secretctl SHALL retain the leak guard that blocks commands whose effect would be to print a resolved secret. Only commands that consume secrets legitimately SHALL be permitted to receive them.

#### Scenario: Echoing a secret is blocked
- **WHEN** a command's sole effect would be to print a resolved template's value
- **THEN** secretctl refuses to run it

### Requirement: Providers are read-only

secretctl SHALL support reading and listing from its configured providers and SHALL NOT support writing, patching, deleting, or rotating provider state. No write verb SHALL be exposed on any provider or as any subcommand.

#### Scenario: No write subcommands exist
- **WHEN** the command surface is enumerated
- **THEN** it contains no `put`, `patch`, `delete`, or `rotate` command

#### Scenario: The provider interface has no write methods
- **WHEN** the provider interface is inspected
- **THEN** it declares no `Put`, `Patch`, `Delete`, or `Supports` method, and no `Writer` interface exists

### Requirement: Hold no state

secretctl SHALL NOT maintain a local database, a cache, or any other on-disk state, except the Vault AppRole client token cache described in the vault-auth capability, and SHALL NOT synchronise with a remote server. Every provider read SHALL go to the provider.

#### Scenario: No database is created
- **WHEN** any command runs
- **THEN** no database or cache file is created in the user's data or config directory, apart from the AppRole token cache when the vault provider is used

#### Scenario: A rotated secret is visible immediately
- **WHEN** a secret's value changes at the provider and a command referencing it runs one second later
- **THEN** the new value is used, with no window in which a previously-read value is substituted

#### Scenario: A provider outage is an error, not a stale read
- **WHEN** a provider is unreachable for a template that previously resolved
- **THEN** the command fails rather than running with an earlier value

#### Scenario: No remote configuration is honoured
- **WHEN** a config file contains a `remote` section
- **THEN** it has no effect — there is no remote to contact and no sync to perform

### Requirement: Run as a command, never as a service

secretctl SHALL NOT expose an HTTP server, listen on a port, or offer a long-running mode. It runs, does its work, and exits.

#### Scenario: No serving subcommand exists
- **WHEN** the command surface is enumerated
- **THEN** it contains no `serve` command and no listen-address setting

### Requirement: Configuration is providers only

secretctl's configuration surface SHALL consist of the provider list and nothing else. Settings for servers, storage, caching, authentication, notification, or remote synchronisation SHALL NOT exist.

#### Scenario: Only providers are configurable
- **WHEN** the configuration structure is inspected
- **THEN** it exposes a provider list and no server, auth, store, crypto, notify, remote, cache, or extension-related section

#### Scenario: A stale config file does not break startup
- **WHEN** an existing config file still carries removed sections from an earlier version
- **THEN** they are ignored rather than causing a parse failure, so an un-migrated file keeps working

### Requirement: Build without cgo

secretctl SHALL build with `CGO_ENABLED=0` and SHALL NOT depend on any cgo-linked package.

#### Scenario: Static build succeeds
- **WHEN** the module is built with `CGO_ENABLED=0`
- **THEN** the build succeeds and the resulting binary is statically linked

#### Scenario: No cgo dependency is reachable
- **WHEN** the module's dependency graph is inspected
- **THEN** it contains no sqlite driver, database driver, HTTP router, or HTTP-signature package
