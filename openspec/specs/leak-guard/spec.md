# leak-guard Specification

## Purpose

What a script that holds a secret may run, so that it does not print the secret by mistake.

## Requirements

### Requirement: Only listed programs run beside a secret

When a script holds a reference, the guard SHALL check every command in it, with or without a reference, before any lookup, and SHALL refuse a program that is not one of: `curl wget kubectl helm ansible ansible-playbook ansible-vault docker podman sshpass scp rsync psql mysql mongosh redis-cli openssl htpasswd aws gcloud az terraform tofu vault consul gh glab git npm pip go cargo python python3 node deno bun ruby perl php`. `--unsafe` turns the guard off.

#### Scenario: Program not listed

- **WHEN** a script runs `echo` or a shell function
- **THEN** it is refused with an error naming the program, the reason and what to do, and nothing is looked up

#### Scenario: No command

- **WHEN** a script only assigns a reference to a variable and breaks no other rule
- **THEN** it is allowed

### Requirement: The program name is read from the command

The guard SHALL take the program name from the command's first word after quote and backslash removal, without its directory. It MUST refuse a name that is not written out.

#### Scenario: Listed program with a path

- **WHEN** a script runs `/usr/bin/curl` with a reference in an argument
- **THEN** it is allowed

#### Scenario: Built program name

- **WHEN** a command's name comes from a variable, substitution, brace or file pattern
- **THEN** it is refused

### Requirement: Wrapped commands are checked

For `sudo`, `timeout`, `nohup`, `docker exec`, `docker compose exec` (also `podman`) and `kubectl exec` the guard SHALL find the command they run and check it by the same rules, at any depth. For `kubectl exec` it is what follows `--`, which MUST be there; options after `exec` are not checked. `docker run`, `docker compose run`, `kubectl run` and `kubectl debug` are checked as `docker` and `kubectl`.

#### Scenario: Printing program behind a wrapper

- **WHEN** a script runs `docker --context h exec c echo` with a reference
- **THEN** it is refused, naming `echo`

### Requirement: An unreadable wrapper is refused

The guard MUST refuse a wrapper when it cannot find the command it runs: an option it does not know, no command, an unquoted variable or substitution, file pattern or braces before the command, or a subcommand that is not written out.

#### Scenario: Unknown wrapper option

- **WHEN** a wrapper has an option the guard does not know
- **THEN** it is refused, naming the option

### Requirement: No code from the command line

The guard SHALL refuse an interpreter option given before the script argument that runs code from the command line: `python -c`, `node` and `bun` `-e`, `--eval`, `-p` and `--print`, `bun exec`, `bun repl`, `deno eval`, `ruby -e`, `perl -e` and `-E`, `php -r`, `-B`, `-R`, `-E` and their long forms, also combined with other short options. It MUST refuse an unquoted variable, substitution or pattern up to the script argument, and an unknown `deno` option before the subcommand.

#### Scenario: Inline code

- **WHEN** a script runs `python3 -Bc code`
- **THEN** it is refused

#### Scenario: Option of the script

- **WHEN** a script runs `node x.js -e`
- **THEN** it is allowed

### Requirement: Shell syntax does not print values

The guard SHALL refuse `select`, and a `declare`, `typeset`, `export`, `readonly` or `local` that has `-p`, `-f` or `-F`, names no operand or has a word that may be such an option or is not written out up to `=`. It SHALL refuse `${NAME:?word}` and `${NAME?word}` unless word is plain literal text, and `>&` or `<&` with a target that is not written out.

#### Scenario: Printing declaration

- **WHEN** a script runs `export -p` or a bare `declare`
- **THEN** it is refused

#### Scenario: Built message

- **WHEN** a script holds `${NAME:?$OTHER}`
- **THEN** it is refused
