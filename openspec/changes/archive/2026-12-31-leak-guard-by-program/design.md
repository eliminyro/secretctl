## Decisions

- The guard takes the interpreter's syntax tree, with a marker word where each value will go, so both see the same commands and no value is present.
- Programs are matched by exact name against one list. Anything not listed is refused, so shell builtins and functions need no list of their own.
- A wrapper is read with a small table of its options. A word the guard cannot read before the inner command refuses the script.

## Non-goals

- A sandbox. An allowed program can print what it is given, and an author who hides a command on purpose is out of scope.
