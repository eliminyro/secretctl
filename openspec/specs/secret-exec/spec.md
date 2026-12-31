# secret-exec Specification

## Purpose

How `exec` puts secret values into a command, and which positions can hold a reference.

## Requirements

### Requirement: A value is literal text

`exec` SHALL give a program each value unchanged where its reference stands, whether the reference is quoted or not. The value MUST NOT be split, expanded, matched as a pattern or run as shell code.

#### Scenario: Value with shell syntax

- **WHEN** an unquoted reference in an argument resolves to a value holding spaces, quotes, `$(…)` or `;`
- **THEN** the program receives one argument equal to the value and nothing in it is executed

#### Scenario: Value holding reference text

- **WHEN** a value contains the text of another reference
- **THEN** the program receives that text as it is

#### Scenario: Empty value

- **WHEN** an unquoted reference in an argument resolves to the empty string
- **THEN** the program receives one empty argument

#### Scenario: Binary value

- **WHEN** a value holds a NUL byte or invalid UTF-8
- **THEN** `exec` fails naming the reference and runs nothing

### Requirement: A reference stands only in listed places

`exec` SHALL accept a reference, alone or inside a word, quoted or not, only in a command's arguments after its name, in the value of an assignment (also with `export`, `declare`, `local`, `readonly` or `typeset` when the declaration makes no name reference), in a heredoc or here-string, and in the list of a `for … in`. Anywhere else `exec` MUST refuse the command before any lookup or program start, naming the reference and what to write instead.

#### Scenario: Reference in another place

- **WHEN** a command holds a reference inside `[[ … ]]`
- **THEN** `exec` fails, says to put the value in a variable first, runs nothing and looks nothing up

### Requirement: Words the interpreter rewrites are refused

`exec` MUST refuse a reference in an argument, list word or array element that also has an unquoted brace expansion or file name pattern (`*`, `?`, `[`), before any lookup or program start, saying what to quote. A backslash does not quote a pattern character.

#### Scenario: Reference in a word with brace expansion

- **WHEN** an argument holds a reference and an unquoted `{a,b}`
- **THEN** `exec` fails and says to quote the braces or write the words out

#### Scenario: Reference in a file name pattern

- **WHEN** an argument holds a reference and an unquoted `?`
- **THEN** `exec` fails and says to quote the word

#### Scenario: Escaped pattern character

- **WHEN** an argument holds a reference and `\?` outside quotes
- **THEN** `exec` fails and says to quote the word

### Requirement: An interpreter crash carries no value

When the shell interpreter panics while running the command, `exec` SHALL exit 1 with a fixed error that holds no value. A panic in a goroutine of the interpreter (pipes, background jobs) is not covered.

#### Scenario: Panic in pattern matching

- **WHEN** a value kept in a variable makes the interpreter panic
- **THEN** `exec` reports that the interpreter crashed, without the value

### Requirement: Lookups follow parsing

`exec` SHALL look up secrets only after the command parses and, when a reference stands outside comments, passes the leak guard, once per distinct reference, and SHALL ignore references in comments. The leak guard SHALL judge the same parsed text that runs.

#### Scenario: Syntax error

- **WHEN** a command holding a reference does not parse
- **THEN** `exec` fails with an error showing the reference as written and looks nothing up

#### Scenario: Reference in a comment

- **WHEN** a reference appears only in a comment
- **THEN** it is not looked up and causes no error

### Requirement: Errors of exec carry no value

Errors from the leak guard, parsing and lookup MUST NOT contain a resolved value. Messages of the shell interpreter and of the programs that run are their own, except that in a script that holds a reference, the message for a redirect which cannot be opened MUST NOT name the path.

#### Scenario: Redirect cannot be opened

- **WHEN** a script holds a reference, a redirect's path comes from a value and the file cannot be opened
- **THEN** the command fails with a message that does not hold the value

#### Scenario: Later lookup fails

- **WHEN** one reference resolves and the next lookup fails
- **THEN** the error names the failing reference and contains no resolved value
