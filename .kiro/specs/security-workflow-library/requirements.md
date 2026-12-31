# Requirements: security workflow library

## Introduction

CI files show only the automated half of security work. This spec adds the human half: who triages,
who approves, what waits, and how work ends. It ships ready-made processes for the maintainer's own
repos and for client work, joins them to the derived map, and compares AS-IS with TO-BE.

**Out of scope:** sending messages, opening tickets, changing repo settings and storing client records.

## Requirements

### Requirement 1: Describe the human steps

**User story:** As a maintainer, I want to write down human steps in a small file, so that the map covers the whole process.

1. WHEN `--process FILE` is given THE SYSTEM SHALL read roles, steps, decisions, waits, deadlines and end states from that TOML file.
2. THE SYSTEM SHALL mark each element from the file `stated` when it names the role that confirmed it and a date, and `assumed` otherwise.
3. IF the file has an unknown setting, a step with no role, a link to a missing step, a step that cannot be reached, or a path with no end THEN THE SYSTEM SHALL stop with exit code 2 and name the entry.
4. THE SYSTEM SHALL require roles, such as "Repo owner", and SHALL warn when a role contains an email address or an `@` name.
5. THE SYSTEM SHALL let a stated step name the derived job it follows, and draw one joined process.
6. IF a stated step names a derived job that no longer exists THEN THE SYSTEM SHALL list the broken link and mark the map `incomplete`.
7. THE SYSTEM SHALL NOT let the file change a check state, a finding or a verdict.

### Requirement 2: Processes for own repos

**User story:** As the owner of several repos, I want standard processes, so that every repo handles findings the same way.

1. THE SYSTEM SHALL ship these processes: `repo-change` (pull request to merge), `repo-schedule` (scheduled scan across repos to triage) and `repo-release` (tag to publish).
2. THE SYSTEM SHALL model all three scan verdicts as separate paths, with `INCOMPLETE` leading to "Repair the check" and never to merge.
3. THE SYSTEM SHALL model an accepted risk with an owner, a reason and an expiry, and return it to triage when it expires.
4. WHEN a finding is a possible secret THE SYSTEM SHALL route it to "Confirm whether the key is live" before any fix step.
5. THE SYSTEM SHALL model publishing with short-lived sign-in as the TO-BE for `repo-release`.
6. WHEN `uss map --library` is run THE SYSTEM SHALL list each process with its trigger, end states and roles.

### Requirement 3: Processes for client work

**User story:** As a consultant, I want client processes with stop points and proof, so that each engagement is safe and repeatable.

1. THE SYSTEM SHALL ship these processes: `client-key-replacement`, `client-baseline` and `client-change-watch`.
2. THE SYSTEM SHALL start each client process with a scope step that names the approver, the repos in scope, the data that must not be touched and where results may be stored.
3. IF no approver is named, or out-of-scope data is found, THEN THE SYSTEM SHALL route the process to a "Stopped" end state.
4. THE SYSTEM SHALL put every step that changes a client system in a client lane, or directly after a client approval step.
5. WHEN a live exposed key is found THE SYSTEM SHALL route past the remaining search steps to replacement.
6. THE SYSTEM SHALL require the scope step to record whether logs are saved before or after revocation, and SHALL NOT choose for the client.
7. THE SYSTEM SHALL model key replacement as: add the new access, run both, switch, revoke the old key, then prove that the old key fails and the release still works.
8. IF the new access fails THEN THE SYSTEM SHALL route to an undo step before any revocation.
9. THE SYSTEM SHALL end each client process with a hand-over that names an owner and the next review date.

### Requirement 4: Start from a library process

**User story:** As a consultant, I want to copy a standard process and adjust it, so that I do not start from a blank page.

1. WHEN `uss map --init NAME --out FILE` is run THE SYSTEM SHALL write a copy of that process with every element marked `assumed`.
2. THE SYSTEM SHALL list the questions still open, asking at most five at a time and offering a default for each.
3. WHERE the optional agent skill is installed THE SYSTEM SHALL let an AI agent ask those questions and edit the process file, while `uss map` validates and draws it.
4. THE SYSTEM SHALL include walk-throughs of three cases for people to check: a simple one, a common exception and a rare one.
5. WHILE any element is `assumed` THE SYSTEM SHALL label the diagram "Draft: not confirmed" and list those elements.

### Requirement 5: Compare AS-IS with TO-BE

**User story:** As a repo owner, I want to see what would change and why, so that I can choose improvements.

1. WHEN `uss map --compare AS-IS.json TO-BE.json` is run THE SYSTEM SHALL list removed, new, moved and changed steps, matched by id and then by name.
2. THE SYSTEM SHALL show the requirement 6.2 counts of process-map-engine side by side for both maps.
3. THE SYSTEM SHALL propose changes only from its written pattern table, and SHALL give each one its signal, change and risk.
4. THE SYSTEM SHALL offer changes as options and SHALL NOT mark one as chosen.
5. WHEN a TO-BE step replaces a check that was proven THE SYSTEM SHALL list it as "proof needed again".
6. IF a TO-BE removes the last check that can block before a merge or publish step THEN THE SYSTEM SHALL list it first, as a loss of protection.
7. THE SYSTEM SHALL draft a backlog entry for each change with the item, the expected effect and the measure to follow.

### Requirement 6: Keep client material private

**User story:** As a client, I want my process kept out of public places, so that a map does not help an attacker.

1. THE SYSTEM SHALL ship library processes and tests with invented names only.
2. IF `--out` is inside a Git working copy and is not ignored by Git THEN THE SYSTEM SHALL warn that the map could be committed.
3. WHERE `--redact` is used THE SYSTEM SHALL replace the repo name, file paths, branch names and outside service names with stable labels in every output.
4. THE SYSTEM SHALL print the location of every file written, so that the user can delete them.
