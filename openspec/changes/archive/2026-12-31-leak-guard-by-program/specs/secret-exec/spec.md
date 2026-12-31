## MODIFIED Requirements

### Requirement: Errors of exec carry no value

Errors from the leak guard, parsing and lookup MUST NOT contain a resolved value. Messages of the shell interpreter and of the programs that run are their own, except that in a script that holds a reference, the message for a redirect which cannot be opened MUST NOT name the path.

#### Scenario: Redirect cannot be opened

- **WHEN** a script holds a reference, a redirect's path comes from a value and the file cannot be opened
- **THEN** the command fails with a message that does not hold the value

#### Scenario: Later lookup fails

- **WHEN** one reference resolves and the next lookup fails
- **THEN** the error names the failing reference and contains no resolved value
