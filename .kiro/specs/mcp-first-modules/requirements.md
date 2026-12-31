# Requirements: MCP-first modules

## Introduction

Each scanner feature becomes a module with one contract. A small MCP server offers those modules to an
AI agent as jobs, such as "check this repo". The command line and CI call the same modules, so all three
give the same answer. "MCP first" means a feature is designed as a job an agent can ask for, before its
command-line options are added. It does not mean the scanner needs an agent, or that an agent decides anything.

**Out of scope:** a hosted or remote server, accounts, exploiting live systems, applying fixes, a gateway that sits
between agents and other MCP servers, and any "safe" or "approved" label.

## Requirements

### Requirement 1: One contract for every module

**User story:** As the maintainer, I want every feature built the same way, so that I can add one without touching the rest.

1. THE SYSTEM SHALL describe each module with a name, version, inputs, output schema, authority, needs, known tooling gaps and self-test.
2. THE SYSTEM SHALL use exactly one authority for each module: `read` (reads the repo), `plan` (writes a proposal to the output folder) or `ask` (needs a named person first).
3. THE SYSTEM SHALL require each module that reports findings to find its planted sample before its result counts, as v3 engines do.
4. WHEN a module cannot run, parse a file or support a language THE SYSTEM SHALL return `did-not-run` or `incomplete` with the reason, and SHALL NOT return an empty result as clean.
5. THE SYSTEM SHALL return known tooling gaps with every result, including the file types and languages found in the repo that no module read.
6. WHEN the same module runs with the same commit, version and options from the command line, CI or MCP THE SYSTEM SHALL return the same findings, engine states and verdict.
7. THE SYSTEM SHALL keep the scanner and its command line working when the MCP part is not installed.

### Requirement 2: A few jobs, not many commands

**User story:** As someone asking an agent for help, I want it to pick the right tool from my own words, so that I get an answer in one or two steps.

1. THE SYSTEM SHALL offer at most six tools: `check_repo`, `explain_finding`, `compare_scans`, `review_mcp_tools`, `map_repo` and `document_rules`.
2. THE SYSTEM SHALL offer a tool only when its module is built and passes its self-test.
3. THE SYSTEM SHALL state in each description what the tool does, what it needs, when not to use it and which tool to use instead.
4. THE SYSTEM SHALL NOT put instructions about other servers, hidden text or requests for secrets in a tool name, description, schema or error.
5. WHEN `check_repo` finishes THE SYSTEM SHALL return the verdict, engine states, counts, one next action and a scan id that the other tools accept.
6. WHEN a result has more than 20 items THE SYSTEM SHALL return the most severe 20, the total and how to get the next page.
7. WHEN a pull request changes a tool name, description or schema THE SYSTEM SHALL run a fixed set of 20 to 40 prompts, each with the tool it should reach, and report every miss.

### Requirement 3: Safe when the caller improvises

**User story:** As a repo owner, I want an agent to be unable to do harm through the scanner, so that I can leave it connected.

1. THE SYSTEM SHALL read only inside the folders named when the server starts, after resolving symbolic links, and SHALL refuse every other path.
2. IF the server is started without a folder THEN THE SYSTEM SHALL stop with an example of the correct command.
3. THE SYSTEM SHALL NOT write to a scanned repo, run its code, install its packages or change its settings through any tool.
4. THE SYSTEM SHALL NOT offer a tool that accepts a risk, weakens a policy, updates the MCP lock file or marks a finding as closed.
5. WHEN one of those steps is needed THE SYSTEM SHALL name the file or command and the role that must act.
6. THE SYSTEM SHALL make no network requests unless the server was started with network access allowed, and SHALL then name each host in the result.
7. IF a module needs the network and it is not allowed THEN THE SYSTEM SHALL return `did-not-run` for that module, so that the verdict is not a pass.
8. THE SYSTEM SHALL reject unknown, oversized or wrongly typed arguments before a module starts.
9. THE SYSTEM SHALL limit run time, file count and output size, and SHALL return `incomplete` when it reaches a limit.
10. THE SYSTEM SHALL mark each tool read-only, destructive or idempotent only where a test proves it.

### Requirement 4: Repo text is data, not instructions

**User story:** As someone scanning code I do not trust, I want its text unable to steer my agent, so that a scan does not become the attack.

1. THE SYSTEM SHALL return repo-supplied text only in named data fields, never in guidance, next actions or error text.
2. THE SYSTEM SHALL remove control, invisible and direction-changing characters from repo text, and say that it did.
3. THE SYSTEM SHALL replace text that matches a known secret format with "[removed]" in every result.
4. WHEN text in the repo reads like an instruction to an AI agent THE SYSTEM SHALL report where it is, and SHALL NOT repeat it in full.
5. THE SYSTEM SHALL tell the reader that these steps lower the risk of prompt injection and do not remove it.

### Requirement 5: Errors that teach

**User story:** As an agent, I want each error to say what to do next, so that I do not guess or retry forever.

1. WHEN a call fails THE SYSTEM SHALL say what failed, why, and one valid next call or human step.
2. THE SYSTEM SHALL use a fixed error code for each cause, so that errors can be counted and tested.
3. IF an engine is missing THEN THE SYSTEM SHALL return the verdict as incomplete and name the engine, rather than fail the whole call.
4. THE SYSTEM SHALL NOT show a stack trace, environment value or path outside the allowed folders.

### Requirement 6: Bring in other tools' findings, unproven

**User story:** As a consultant, I want findings from other scanners in one place without treating them as true, so that I check the ones that matter.

1. WHEN a SARIF 2.1.0 file is given to `check_repo` THE SYSTEM SHALL add its findings with the tool name, version and state `reported, not verified`.
2. WHEN an imported finding matches a v3 finding on file, line and weakness THE SYSTEM SHALL link the two and keep both sources.
3. THE SYSTEM SHALL count imported findings apart from its own, and SHALL NOT let them make a failed or incomplete scan pass.
4. IF an imported finding points to a file or commit that is not in the scanned copy THEN THE SYSTEM SHALL mark it `cannot check`.
5. WHEN a person or a rerun check confirms or refutes a finding THE SYSTEM SHALL store the state, reason, role and date. A false positive needs a reason.

### Requirement 7: Prove a fix with the original check

**User story:** As a repo owner, I want a fix tested by the check that found the problem, so that "fixed" means something.

1. WHEN `compare_scans` is given two scan ids THE SYSTEM SHALL list new, remaining, gone and not-checked findings.
2. THE SYSTEM SHALL call a finding `fixed` only when the same engine ran in both scans, passed its self-test in the second, and read the file or its replacement.
3. IF the engine, rule or file was removed between scans THEN THE SYSTEM SHALL say `not proven` and name what was removed.
4. THE SYSTEM SHALL say that a gone finding is evidence about the code, not proof about a running system.

### Requirement 8: Review other MCP servers

**User story:** As someone about to connect an MCP server, I want its tools checked and pinned, so that a later change needs a decision.

1. WHEN `review_mcp_tools` is run on source or a saved tool list THE SYSTEM SHALL list each tool's name, description, schemas, annotations and the access its code shows.
2. WHEN the reviewed copy differs from the lock file THE SYSTEM SHALL show which part changed and its old and new text.
3. IF a tool says it is read-only but its code shows a write, shell or outbound call THEN THE SYSTEM SHALL report the mismatch.
4. WHERE only a remote server's tool list is available THE SYSTEM SHALL mark the review "observed only: behavior not checked".
5. THE SYSTEM SHALL state that a matching hash shows that definitions did not change, not that behavior did not.

### Requirement 9: Hold the server to its own rules

**User story:** As a user, I want proof that the scanner's own server is sound, so that I do not add a risk to find risks.

1. THE SYSTEM SHALL scan and lock its own server with the `mcp` engine on every pull request.
2. THE SYSTEM SHALL run the official MCP conformance scenarios that apply, for each protocol revision it claims to support, and list those that do not apply with the reason.
3. THE SYSTEM SHALL test escaping paths, poisoned repo text, huge input, a missing engine and a made-up approval, and SHALL fail the build if any succeeds.
4. THE SYSTEM SHALL run a set of golden prompts on at least three agent hosts before a release, and record the host, version and date.
5. THE SYSTEM SHALL install the MCP part only from versions pinned with hashes, in an optional add-on.
6. THE SYSTEM SHALL keep a local log of each call with the tool, commit, time, result state and scan id, without repo text or arguments that match a secret format.
7. THE SYSTEM SHALL name an owner who rechecks the server after each MCP specification release.
