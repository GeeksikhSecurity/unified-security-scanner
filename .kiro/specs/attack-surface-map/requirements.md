# Requirements: attack surface map

## Introduction

This spec reads source code and lists where outside input can enter, which guards were seen on the way, and what
that input might reach: files, databases, shell commands and outside services. It gives a reviewer a starting map.

It reads code only. A path in this map is a **hypothesis** until someone with permission tests it.

**Out of scope:** sending traffic, live hosts, cloud accounts, exploit code, and languages with no reader. The first version reads
Python in full, and lists JavaScript and TypeScript entry points without following them.

## Requirements

### Requirement 1: Find the ways in

**User story:** As a reviewer, I want every way into the system listed with its location, so that I know where to look first.

1. WHEN `uss map PATH --view attack-surface --out DIR` is run THE SYSTEM SHALL list entry points from code, config and CI files with kind, name, file and line.
2. THE SYSTEM SHALL use these kinds: web route, webhook, MCP tool, command line, message or schedule, CI trigger, and container port.
3. THE SYSTEM SHALL find routes set by decorators and routes registered by a function call.
4. WHEN a route is mounted under a prefix THE SYSTEM SHALL show the full path, or mark the prefix "not resolved".
5. WHEN a framework is imported but no entry point of its kind is found THE SYSTEM SHALL report that as a likely gap.
6. THE SYSTEM SHALL count entry points by kind, and files by language as read, partly read and not read.

### Requirement 2: Describe guards without overclaiming

**User story:** As a maintainer, I want to see which guards protect each entry point, so that I check the right ones and am not falsely accused.

1. THE SYSTEM SHALL list guards seen on the entry point, on its router and on the whole application, each with file and line.
2. THE SYSTEM SHALL use these guard types: sign-in, permission, input check, rate limit, signature check and cross-site request check.
3. WHEN no guard is seen THE SYSTEM SHALL write "no guard seen", and SHALL NOT write "unauthenticated" or "vulnerable".
4. WHEN an application-wide guard exists THE SYSTEM SHALL show it beside each entry point it may cover, with any exceptions the code names.
5. WHERE the project names its own guards in `.uss-surface.toml` THE SYSTEM SHALL use those names and show them as `stated`.
6. THE SYSTEM SHALL NOT turn "no guard seen" into a finding that fails a scan.

### Requirement 3: Follow input to what it can reach

**User story:** As a reviewer, I want to know what each entry point might touch, so that I can put the risky ones first.

1. THE SYSTEM SHALL follow calls from each entry point up to a stated depth, and list reach of these types: shell, code evaluation, file, database, outside service, secret and AI model.
2. THE SYSTEM SHALL list each step of a path with file and line.
3. THE SYSTEM SHALL count the calls it could not follow, overall and for each entry point.
4. IF a call on the way could not be followed THEN THE SYSTEM SHALL write "at least" before the reach, and SHALL NOT say that something cannot be reached.
5. THE SYSTEM SHALL list outside hosts only when the code names them, and otherwise write "set at run time".
6. WHEN v3 has a finding on a path THE SYSTEM SHALL link the finding to each entry point that may lead to it.

### Requirement 4: Put the worst combinations first

**User story:** As a security lead, I want weak spots considered together, so that two small problems that make one big one are not missed.

1. THE SYSTEM SHALL order entry points by a written table of reasons, and show the reason for each position.
2. THE SYSTEM SHALL place first an entry point that an outsider can start, with no guard seen, that may reach shell, code evaluation or a secret.
3. WHEN two or more findings of any severity lie on one path THE SYSTEM SHALL list them as one combination to review.
4. THE SYSTEM SHALL list trust assumptions on a path, such as "the caller is internal", each with its file and line or the mark `assumed`.
5. THE SYSTEM SHALL NOT give a numeric score or claim that a path can be exploited.

### Requirement 5: Join code, pipeline and agent surfaces

**User story:** As an owner, I want the app, its pipeline and its AI tools on one map, so that a path across them is visible.

1. THE SYSTEM SHALL join entry points to the process map where a workflow builds, tests or publishes that code.
2. WHEN a CI trigger can be started by someone outside the project THE SYSTEM SHALL list it as an entry point with the secrets and permissions its jobs hold.
3. WHEN an MCP tool passes an argument to a path THE SYSTEM SHALL show the tool, the argument and what it may reach.
4. THE SYSTEM SHALL add a reference to a security standard only from upstream-references, and SHALL show it as a question to check, not a failure.

### Requirement 6: Say what each path is worth

**User story:** As a consultant, I want each path labeled by how sure we are, so that nobody acts on a guess.

1. THE SYSTEM SHALL give each path one state: `hypothesis`, `confirmed by test`, `refuted` or `accepted`.
2. WHEN a path becomes `confirmed by test` THE SYSTEM SHALL require the test, date, role and a record that testing was authorized.
3. WHEN a path becomes `refuted` THE SYSTEM SHALL require a reason, and keep it, so that the same path is not raised again without a change.
4. IF a file on a refuted or confirmed path changes THEN THE SYSTEM SHALL return the path to `hypothesis` and say why.
5. THE SYSTEM SHALL give each path a confidence of high, medium or low, and SHALL use low when any file on it was not fully read.

### Requirement 7: Draw and share it safely

**User story:** As a reader, I want one clear picture and a full list, so that I can grasp it quickly and check it later.

1. THE SYSTEM SHALL write `surface.json`, a Markdown list and a drawing plan of at most 7 elements for each visual.
2. THE SYSTEM SHALL apply requirements 5 and 7 of process-map-engine to the visuals and to repo-supplied text.
3. THE SYSTEM SHALL state the limits in every output: code only, reach is a lower bound, and run-time settings were not seen.
4. THE SYSTEM SHALL compare two maps and list new, removed and changed entry points, guards and reach.
5. WHEN a map is made for a repo the user does not own THE SYSTEM SHALL label it "Private until the maintainer has seen it".
