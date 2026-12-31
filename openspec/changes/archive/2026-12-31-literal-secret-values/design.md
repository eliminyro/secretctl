## Context

The command runs in the in-process mvdan.cc/sh interpreter, which gives access to the syntax tree before execution.

## Goals / Non-Goals

**Goals:** values reach programs byte for byte; errors never contain a value.

**Non-Goals:** quoting for a second shell started by the command; zeroing the Go string copies held by the syntax tree.

## Decisions

- Each reference becomes a random marker word, the marked script is parsed, and each marker is replaced in the tree by a single-quoted part holding the value. Escaping the value and pasting it in was rejected: the escaping depends on the quoting context and the value would still pass through the parser.
- Markers are replaced only in a short list of words: command arguments, assignment values, heredocs, here-strings and `for … in` lists. The interpreter reads text in other places as patterns, names or arithmetic, or splits it again.
- After the replacement, the printed tree must hold no marker; the tree holds no comments, so commented-out references do not count. New syntax positions therefore fail closed.
- A word with a reference and a brace expansion is refused, because the interpreter's brace expansion shares slices and garbles a word cut into parts.
- A word with a reference and a file name pattern is refused, because the interpreter's matching panics on some characters and prints the value. Refusing those values instead was rejected: they are ordinary text such as dashes and curly quotes.
- A panic during the run is recovered and replaced by a fixed error, for values that reach a pattern through a variable.
- The leak guard reads the marked text, so it splits commands the way the interpreter does.

## Risks / Trade-offs

- Some commands need an extra variable assignment.
- A panic in a goroutine of the interpreter still prints its message.
- `eval`, `trap` and `alias` parse their arguments again. The leak guard refuses them by default.
