## Why

The leak guard is a safety net against a script printing a secret by mistake. To do that it has to judge the program each command really runs.

## What Changes

- The guard reads the parsed script the interpreter runs and decides by the program name of each command.
- The command behind `sudo`, `timeout`, `nohup`, `docker exec`, `podman exec` and `kubectl exec` is found from the command's words and checked the same way.
- Inline code options, printing declarations, `${NAME:?…}` messages and built `>&` targets are refused.
- A script holding a reference and running no command is allowed.
- In such a script, the message for a redirect that cannot be opened names no path.

## Capabilities

### New Capabilities

- `leak-guard`: what a script holding a secret may run.

### Modified Capabilities

- `secret-exec`: in a script that holds a reference, a redirect that cannot be opened names no path.

## Impact

`internal/leakguard`, `internal/executor`, `exec` help and the README.
