## Why

`exec` pasted resolved values into the script before parsing it, so a value with spaces, quotes, `$`, backticks, `;`, `#` or a newline was split, changed or executed, after the leak guard had passed the original text.

## What Changes

- A value is inserted into the parsed command as literal text and is never parsed.
- **BREAKING**: a reference is accepted only in command arguments, assignment values, heredocs, here-strings and `for … in` lists; anywhere else the command is refused before anything runs.
- References in comments are ignored.
- Each distinct reference is looked up once per run, after the command parses and passes the leak guard.

## Capabilities

### New Capabilities

- `secret-exec`: how `exec` puts secret values into a command.

### Modified Capabilities

## Impact

`internal/executor`, `internal/template`, `exec` help, README. Scripts that relied on a value being split or interpreted behave differently.
